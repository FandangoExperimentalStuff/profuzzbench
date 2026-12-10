# =====================================================================================================
# FTP (RFC 959 core with RFC 1123, RFC 5797, RFC 854 Telnet, extensions RFC 2389, 2428, 2228, 4217, 2640, 3659)
# Fandango party Client = FTP user-PI/user-DTP, Server = FTP server-PI.
# Control connection: Client <-> Server. Data connection: ClientData <-> ServerData (party classes below).
# =====================================================================================================

import os, random, re, base64, string, threading, time
from fandango.language.symbols import NonTerminal

# ============================== TEST SETUP: everything the test setup decides =========================
FTP_USER = os.environ.get("FTP_USER", "ftpuser")             # the one configured user name
FTP_PASS = os.environ.get("FTP_PASS", "ftppass")             # its configured password
FTP_ACCT = os.environ.get("FTP_ACCT", "ftpacct")             # the configured account information (ACCT)
FTP_FILES = os.environ.get("FTP_FILES", "hello.txt,lines.txt,data.bin,sub/nested.txt").split(",")   # existing files the setup offers (every file of the server setups)
FTP_DIRS = os.environ.get("FTP_DIRS", "sub,sub/deeper").split(",")                   # existing directories the setup offers
FTP_FIXED_DIRS = os.environ.get("FTP_FIXED_DIRS", "/,.,..").split(",")               # directories that exist for the whole session (never removed)
FTP_ACTIVE_PORTS = [int(p) for p in os.environ.get("FTP_ACTIVE_PORTS", "40101,40102,40103").split(",")]  # ports Fandango listens on for PORT/EPRT
# the ports share one high byte (the PORT argument gives the high byte once, the low byte is picked per request)
FTP_ACTIVE_PORTS_ALT = [int(p) for p in os.environ.get("FTP_ACTIVE_PORTS_ALT", "55656,55658,55659").split(",")]  # ports without the digits 0-4 and 7 (EPRT with a digit as delimiter)
FTP_CLIENT_IP = os.environ.get("FTP_CLIENT_IP", "127.0.0.1")  # address of the data listener (the control connection's local IP)
FTP_SERVER_IP = os.environ.get("FTP_SERVER_IP", "127.0.0.1")  # address the data connection of a passive transfer goes to
TOLERATED = os.environ.get("TOLERATED", "")                  # comma separated names of tolerated server deviations

def tolerated(name):
    return name in [t.strip() for t in TOLERATED.split(",") if t.strip()]

def new_name():
    return "n" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(random.randint(3, 8)))

def wrong_value(valid):
    """A value that differs from the configured one (user name / password of the wrong-value requests)."""
    while True:
        v = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(random.randint(1, 10)))
        if v != valid:
            return v

def ip_numbers(ip):
    return ",".join(ip.split("."))

def ip_octet(index):
    return FTP_CLIENT_IP.split(".")[index]

def valid_time_val(s):
    # RFC 3659 2.3: time-val = 14DIGIT [ "." 1*DIGIT ]: the "." appears only with at least one digit
    return re.fullmatch(r"[0-9]{14}(\.[0-9]+)?", s) is not None

def delimiters_equal(s):
    # RFC 2428 3: "(<d><d><d><tcp-port><d>)": the four delimiters are the same character
    m = re.fullmatch(r"\((.)(.)(.)[0-9]+(.)\)", s)
    return m is not None and len(set(m.groups())) == 1

def reply_code_of(node):
    """The first reply code after the request line of an exchange (or of a reply)."""
    s = str(node)
    m = re.search(r"\r\n([0-9]{3})", s)
    if m is None:
        m = re.match(r"([0-9]{3})", s)
    return m.group(1) if m else ""

def session_root(node):
    while node.parent is not None:
        node = node.parent
    return node

def feat_labels(node):
    """Upper-case feature labels the FEAT replies of the session so far advertise (RFC 2389 3.2)."""
    labels = set()
    for line in session_root(node).find_all_trees(NonTerminal("<feat_line>")):
        words = str(line).strip().upper().split(" ")
        labels.add(words[0])
        if words[0] == "REST" and len(words) > 1:
            labels.add("REST " + words[1])
    return labels

def feat_shown(node):
    return len(session_root(node).find_all_trees(NonTerminal("<r211_feat>"))) > 0

def denied_though_advertised(node, label):
    """An implementation that advertised `label` in FEAT answered 500/502 (command not implemented) (RFC 2389 3.2, C47)."""
    return reply_code_of(node) in ("500", "502") and label in feat_labels(node)

def pathnames_identical(text):
    """RFC 3659 7.2: the pathname component of every MLST entry line is identical."""
    names = []
    for line in text.split("\r\n"):
        if line.startswith(" "):
            names.append(line.split(" ", 1)[1] if line.count(" ") == 1 else line[line.index(" ", 1) + 1:])
    return len(set(names)) <= 1

def last_pwd_path(node):
    """The pathname of the latest 257 reply of the session (RFC 959 4.2.1: quoted, quotes doubled); '/' before any."""
    trees = session_root(node).find_all_trees(NonTerminal("<quoted_pathname>"))
    if not trees:
        return "/"
    text = str(trees[-1])
    return text[1:-1].replace('""', '"')

def last_stou_name(node):
    """The file name of the latest 'FILE: pppp' reply of a STOU (RFC 1123 4.1.2.9); a fresh name before any."""
    for symbol in ("<r150_stou>", "<r125_stou>"):
        trees = session_root(node).find_all_trees(NonTerminal(symbol))
        if trees:
            return str(trees[-1]).split("FILE: ", 1)[1].split("\r\n")[0]
    return "stou-none"

def last_mkd_path(node):
    """The pathname of the latest 257 reply of an MKD/XMKD of the session (RFC 959 4.2.1); a fresh name before any."""
    best = None
    for t in session_root(node).find_all_trees(NonTerminal("<quoted_pathname>")):
        p = t.parent
        while p is not None and not str(p.symbol).startswith("<ex_"):
            p = p.parent
        if p is not None and str(p.symbol) in ("<ex_mkd_x>", "<ex_xmkd_x>"):
            best = t
    if best is None:
        return "mkd-none"
    return str(best)[1:-1].replace('""', '"')

def last_nlst_name(node):
    """A name of the latest NLST listing of the session (RFC 959 4.1.3: pathnames, one per line); a fresh name before any."""
    trees = session_root(node).find_all_trees(NonTerminal("<nlst_name>"))
    if not trees:
        return "nlst-none"
    return str(trees[-1]).rstrip("\r\n")

def last_mlsx_name(node):
    """The pathname of the latest MLSD listing line or MLST entry of the session (RFC 3659 7.2: the pathname component); a fresh name before any."""
    trees = session_root(node).find_all_trees(NonTerminal("<mlsx_pathname>"))
    for t in reversed(trees):
        name = str(t)
        if name and "\xff" not in name:
            return name
    return "mlsd-none"

def err_other_ok(text):
    """A multi-line reply with a code of its own repeats the code on its last line (RFC 959 4.2)."""
    lines = text.split("\r\n")
    if len(lines) <= 2:
        return True
    return lines[-2][:3] == lines[0][:3]

def exchange_of(t):
    p = t.parent
    while p is not None and not str(p.symbol).startswith("<ex_"):
        p = p.parent
    return p

# extensions whose successful use shows that the server implements them: (exchange, reply code or None, labels FEAT must list afterwards)
def tree_path(t):
    """The position of a node in the session tree (child indexes from the root): paths compare in message order."""
    path = []
    while t.parent is not None:
        for i, c in enumerate(t.parent.children):
            if c is t:
                path.append(i)
                break
        t = t.parent
    return path[::-1]

FEAT_USES = (("<ex_mdtm_ok>", None, ("MDTM",)), ("<ex_size_ok>", None, ("SIZE",)), ("<ex_mlst_ok>", None, ("MLST",)),
             ("<ex_mlsd_start>", None, ("MLST",)), ("<ex_mlsd_wait>", None, ("MLST",)), ("<ex_mlsd_nodata_start>", None, ("MLST",)), ("<ex_mlsd_nodata_wait>", None, ("MLST",)),
             ("<ex_mlsd_start_b>", None, ("MLST",)), ("<ex_mlsd_start_c>", None, ("MLST",)),
             ("<ex_opts_mlst_a>", None, ("MLST",)),
             ("<ex_rest_a>", None, ("REST STREAM",)), ("<ex_rest_space_a>", None, ("REST STREAM",)), ("<ex_rest_nonprintable_a>", None, ("REST STREAM",)),
             ("<ex_lang_x>", "200", ("LANG", "UTF8")), ("<ex_lang_feat_x>", "200", ("LANG", "UTF8")), ("<ex_opts_x>", "200", ("UTF8",)),
             ("<ex_pbsz_x>", "200", ("AUTH", "PBSZ", "PROT")), ("<ex_pbsz_prot_a>", None, ("AUTH", "PBSZ", "PROT")), ("<ex_pbsz_prot_p_a>", None, ("AUTH", "PBSZ", "PROT")), ("<ex_pbsz_prot_p_c>", None, ("AUTH", "PBSZ", "PROT")), ("<ex_prot_x>", "200", ("AUTH", "PBSZ", "PROT")), ("<ex_prot_protected_a>", "200", ("AUTH", "PBSZ", "PROT")),
             ("<ex_auth_tls_a>", None, ("AUTH", "PBSZ", "PROT")), ("<ex_auth_tls_b>", None, ("AUTH", "PBSZ", "PROT")),
             ("<ex_auth_tls_c_a>", None, ("AUTH", "PBSZ", "PROT")), ("<ex_auth_tls_c_b>", None, ("AUTH", "PBSZ", "PROT")),
             ("<ex_auth_tls_c>", "534", ("AUTH", "PBSZ", "PROT")), ("<ex_auth_tls_c>", "431", ("AUTH", "PBSZ", "PROT")),
             ("<ex_auth_tls_c_c>", "534", ("AUTH", "PBSZ", "PROT")), ("<ex_auth_tls_c_c>", "431", ("AUTH", "PBSZ", "PROT")))

AFTER_ONLY = ("<ex_lang_x>", "<ex_lang_feat_x>", "<ex_opts_x>")   # RFC 2640 support shows only at the reply: earlier FEAT replies are not bound

def used_extensions(root, reply=None):
    """The FEAT labels the session's successful uses of extensions require (RFC 2389 3.2: FEAT lists every extension supported).
    For a given FEAT reply the uses that show the property only at their own reply (OPTS UTF8, LANG) bind the replies that follow them."""
    need = set()
    shown = set()
    first_shown = None
    for r in root.find_all_trees(NonTerminal("<r211_feat>")):
        got = feat_labels_of(r) & {"UTF8", "LANG"}
        if got and first_shown is None:
            first_shown = r
        shown |= got
    if first_shown is not None and (reply is None or reply is first_shown or tree_path(reply) >= tree_path(first_shown)):
        need.add("UTF8")
    for symbol, code, labels in FEAT_USES:
        for t in root.find_all_trees(NonTerminal(symbol)):
            if code is not None and reply_code_of(t) != code:
                continue
            if symbol == "<ex_opts_x>" and "UTF8" not in str(t).split("\r\n")[0].upper():
                continue
            if reply is not None and symbol in AFTER_ONLY and not tree_path(reply) > tree_path(t):
                continue
            need.update(labels)
            break
    return need

def feat_labels_of(reply):
    labels = set()
    for line in reply.find_all_trees(NonTerminal("<feat_line>")):
        words = str(line).strip().upper().split(" ")
        labels.add(words[0])
        if words[0] == "REST" and len(words) > 1:
            labels.add("REST " + words[1])
    return labels

REST_FORMS = ("<ex_rest_b>", "<ex_rest_nondigit_b>", "<ex_rest_space_b>", "<ex_rest_nonprintable_b>")
OPTS_FORMS = ("<ex_opts_x>", "<ex_opts_mlst_b>", "<ex_opts_space_x>")

def rest_not_implemented(root):
    """REST answered 'not implemented' (502; 500 for the well-formed REST), RFC 3659 5.4: no REST STREAM line then."""
    for n in REST_FORMS:
        for t in root.find_all_trees(NonTerminal(n)):
            if reply_code_of(t) == "502" or (reply_code_of(t) == "500" and n == "<ex_rest_b>"):
                return True
    return False

def opts_not_implemented(root):
    return any(reply_code_of(t) in ("500", "502") for n in OPTS_FORMS for t in root.find_all_trees(NonTerminal(n)))

def feat_consistent(node):
    """RFC 2389 3.2, RFC 3659 3.3/4.3/5.4/7.8, RFC 2640 3.2/4.3, RFC 4217 6: every FEAT reply of the session lists every extension the session used
    successfully (before or after that FEAT; OPTS UTF8 / LANG only for the replies after them), and lists no REST once REST was answered 'not implemented';
    FEAT is not followed by an OPTS answered 'not implemented' (RFC 2389 4)."""
    root = session_root(node)
    need_any = used_extensions(root)
    rest_denied = rest_not_implemented(root)
    if need_any and any(reply_code_of(t) in ("500", "502") for t in root.find_all_trees(NonTerminal("<ex_feat_err>"))):
        return False
    if opts_not_implemented(root) and len(root.find_all_trees(NonTerminal("<r211_feat>"))) > 0:      # RFC 2389 4: OPTS MUST be implemented whenever FEAT is (shown by a FEAT reply)
        return False
    for reply in root.find_all_trees(NonTerminal("<r211_feat>")):
        labels = feat_labels_of(reply)
        if not used_extensions(root, reply) <= labels:
            return False
        if rest_denied and "REST STREAM" in labels:
            return False
        if opts_not_implemented(root):
            return False
    return True

def rest_reply_ok(node, name):
    """RFC 1123 4.1.3.4: 554 and 555 answer a command that follows REST (555 also an APPE): elsewhere they are no reply to a transfer command."""
    if reply_code_of(node) not in ("554", "555"):
        return True
    if node.parent is not None and str(node.parent.symbol) in ("<state_rest>", "<idle_rest>", "<state_rest_nd>", "<idle_rest_nd>"):
        return True
    return reply_code_of(node) == "555" and name == "appe"

TRANSFER_REQUESTS = ("<req_appe>", "<req_appe_noarg>", "<req_appe_nodata>", "<req_retr>", "<req_retr_any>", "<req_retr_missing>", "<req_retr_missing_nodata>", "<req_retr_noarg>", "<req_retr_nodata>", "<req_stor>", "<req_stor_bad>", "<req_stor_existing>", "<req_stor_noarg>", "<req_stor_nodata>", "<req_stou>", "<req_stou_arg>", "<req_stou_nodata>")  # [PFB-FTP-C1] see README.md

def mkd_reply(node):  # [PFB-FTP-T8] see README.md
    """The node lies in the reply to MKD or XMKD."""  # [PFB-FTP-T8] see README.md
    while node is not None and not str(node.symbol).startswith("<rep_"):  # [PFB-FTP-T8] see README.md
        node = node.parent  # [PFB-FTP-T8] see README.md
    return node is not None and str(node.symbol) in ("<rep_mkd_x>", "<rep_xmkd_x>")  # [PFB-FTP-T8] see README.md

def rest_accepted_before(node):  # [PFB-FTP-C1] see README.md
    """A REST answered 350 precedes the transfer command that node answers, with no successful transfer command in between."""  # [PFB-FTP-C1] see README.md
    root = session_root(node)  # [PFB-FTP-C1] see README.md
    here = tree_path(node)  # [PFB-FTP-C1] see README.md
    rests = [p for p in [tree_path(r) for n in ("<ex_rest_a>", "<ex_rest_space_a>", "<ex_rest_nonprintable_a>") for r in root.find_all_trees(NonTerminal(n))] if p < here]  # [PFB-FTP-C1] see README.md
    if not rests:  # [PFB-FTP-C1] see README.md
        return False  # [PFB-FTP-C1] see README.md
    successful = [r for n in TRANSFER_REQUESTS for r in root.find_all_trees(NonTerminal(n)) if max(rests) < tree_path(r) < here and transfer_completed(r)]  # [PFB-FTP-C1] see README.md
    return not successful  # [PFB-FTP-C1] see README.md

def transfer_completed(request):  # [PFB-FTP-C1] see README.md
    """The exchange of the transfer request holds a completion reply (226 or 250)."""  # [PFB-FTP-C1] see README.md
    return any(request.parent.find_all_trees(NonTerminal(n)) for n in ("<r226>", "<r250>"))  # [PFB-FTP-C1] see README.md

def accepted_before(node, symbol):
    """The session accepted this format earlier (the exchange <ex_X_a> answered 200): RFC 959 3.1.2 / 3.4, RFC 1123 4.1.2.13: it is accepted again."""
    return len(session_root(node).find_all_trees(NonTerminal(symbol))) > 0

def restricted(node):
    """RFC 2428 3: EPSV ALL was accepted earlier in the session: PORT, PASV and EPRT are rejected from then on (a re-issued USER is no new session)."""
    root = session_root(node)
    here = tree_path(node)
    alls = [p for p in (tree_path(t) for t in root.find_all_trees(NonTerminal("<ex_epsv_all_a>"))) if p < here]
    if not alls:
        return False
    last = max(alls)
    # RFC 959 4.1.1 REIN: 'all I/O and account information is flushed ... the state of a newly connected session': the EPSV ALL restriction ends with it
    for n in ("<ex_rein_a>", "<ex_rein_120>"):
        for t in root.find_all_trees(NonTerminal(n)):
            if last < tree_path(t) < here:
                return False
    return True

def prev_exchange(node):
    """The exchange (or event) that precedes the exchange <node> in the session: the first child of the previous state node."""
    s = node
    while s is not None and not str(s.symbol).startswith("<state_"):
        s = s.parent
    if s is None or s.parent is None or not str(s.parent.symbol).startswith("<state_"):
        return None
    first = s.parent.children[0]
    if str(first.symbol).startswith(("<idle_", "<closing_")) and first.children:
        first = first.children[0]
    return first

def after_pbsz_ok(node):
    """RFC 2228 3: the exchange directly before <node> is a PBSZ answered 200 (a successful protection buffer size negotiation)."""
    prev = prev_exchange(node)
    return prev is not None and str(prev.symbol) == "<ex_pbsz_x>" and reply_code_of(prev) == "200"

def table_or_restricted(node, table):
    """The reply is one of the codes the command's table lists, or the session is restricted by EPSV ALL (every negative reply is accepted then)."""
    return reply_code_of(node) in table.split(",") or restricted(node)

def feat_denied_after_use(node):
    """RFC 2389 3.2: FEAT answered 'not implemented' (500/502) although the session used an extension that depends on it."""
    return reply_code_of(node) in ("500", "502") and len(used_extensions(session_root(node))) > 0

def ext_shown(node):
    """The session showed that an extension that depends on FEAT/OPTS is implemented (FEAT answered, or an extension used successfully)."""
    return feat_shown(node) or len(used_extensions(session_root(node))) > 0

def mlst_shown(node):
    """RFC 3659 7: the session showed that the server implements MLST: FEAT lists it, MLST/MLSD succeeded, or OPTS MLST was answered 200."""
    root = session_root(node)
    return "MLST" in feat_labels(node) or any(len(root.find_all_trees(NonTerminal(n))) > 0 for n in
        ("<ex_mlst_ok>", "<ex_mlsd_start>", "<ex_mlsd_wait>", "<ex_mlsd_nodata_start>", "<ex_mlsd_nodata_wait>", "<ex_mlsd_start_b>", "<ex_mlsd_start_c>", "<ex_opts_mlst_a>"))

def opts_ext_shown(node):
    """RFC 5797 Table 1 note 1 / RFC 2389 4: OPTS is implemented together with every extension that depends on it: FEAT answered (RFC 2389 4), or MLST/MLSD shown (RFC 3659 7.9)."""
    return feat_shown(node) or mlst_shown(node)

# exchanges whose acceptance (234/334/235/335) shows RFC 2228 support, and the documented-code exchanges whose replies 534, 431, 535, 533, 536, 63z do
SEC_SUCCESS = ("<ex_auth_tls_a>", "<ex_auth_tls_b>", "<ex_auth_tls_c_a>", "<ex_auth_tls_c_b>", "<ex_auth_other_a>", "<ex_auth_other_b>", "<ex_auth_gssapi_a>", "<ex_auth_gssapi_b>", "<ex_auth_krb4_a>", "<ex_auth_krb4_b>",
               "<ex_auth_unreg_a>", "<ex_auth_unreg_b>", "<ex_adat_a>", "<ex_adat_b>", "<ex_pbsz_prot_a>", "<ex_pbsz_prot_a421>", "<ex_pbsz_prot_p_a>", "<ex_pbsz_prot_p_c>", "<ex_pbsz_prot_p_a421>")
SEC_DOCUMENTED = ("<ex_auth_tls_c>", "<ex_auth_tls_c_c>", "<ex_auth_other_c>", "<ex_auth_gssapi_c>", "<ex_auth_krb4_c>", "<ex_auth_unreg_c>", "<ex_adat_c>", "<ex_adat_noauth_x>", "<ex_pbsz_x>", "<ex_prot_x>", "<ex_prot_protected_a>", "<ex_prot_protected_b>",
                  "<ex_ccc_x>", "<ex_mic_x>", "<ex_conf_x>", "<ex_enc_x>")
SEC_ONLY_CODES = ("534", "431", "535", "533", "536", "631", "632", "633")

def rfc2228_shown(node):
    """The session showed that the server implements RFC 2228 / RFC 4217: FEAT lists AUTH, PBSZ or PROT, or AUTH answered 234/334, PBSZ/PROT answered 200."""
    root = session_root(node)
    if feat_labels(node) & {"AUTH", "PBSZ", "PROT"}:
        return True
    if any(len(root.find_all_trees(NonTerminal(n))) > 0 for n in SEC_SUCCESS):
        return True
    for n in SEC_DOCUMENTED:
        for t in root.find_all_trees(NonTerminal(n)):
            if reply_code_of(t) in SEC_ONLY_CODES or (reply_code_of(t) == "200" and n in ("<ex_pbsz_x>", "<ex_prot_x>", "<ex_prot_protected_a>")):
                return True
    return False

def gssapi_shown(node):
    """RFC 2228 Appendix I: the session showed that the server supports GSSAPI (FEAT AUTH line, or an earlier 334 to AUTH GSSAPI)."""
    root = session_root(node)
    for line in root.find_all_trees(NonTerminal("<feat_auth>")):
        if "GSSAPI" in str(line).upper():
            return True
    return len(root.find_all_trees(NonTerminal("<ex_auth_gssapi_b>"))) > 0

def krb4_shown(node):
    """RFC 2228 Appendix II: the session showed that the server supports KERBEROS_V4 (FEAT AUTH line, or an earlier 334 to AUTH KERBEROS_V4)."""
    root = session_root(node)
    for line in root.find_all_trees(NonTerminal("<feat_auth>")):
        if "KERBEROS_V4" in str(line).upper():
            return True
    return len(root.find_all_trees(NonTerminal("<ex_auth_krb4_b>"))) > 0

AUTH_ACCEPTED = ("<ex_auth_tls_a>", "<ex_auth_tls_b>", "<ex_auth_tls_c_a>", "<ex_auth_tls_c_b>", "<ex_auth_other_a>", "<ex_auth_other_b>", "<ex_auth_gssapi_a>", "<ex_auth_gssapi_b>",
                 "<ex_auth_krb4_a>", "<ex_auth_krb4_b>", "<ex_auth_unreg_a>", "<ex_auth_unreg_b>")

def adat_reply_ok(node):
    """RFC 2228 Appendix II: a 235 reply to ADAT carries 'ADAT=' and base 64 text when the mechanism of the latest accepted AUTH exchange
    (234/334, wherever it sits: first AUTH or a re-AUTH in the AUTH state) is KERBEROS_V4."""
    root = session_root(node)
    here = tree_path(node)
    latest = None
    latest_path = None
    for n in AUTH_ACCEPTED:
        for t in root.find_all_trees(NonTerminal(n)):
            pt = tree_path(t)
            if pt < here and (latest_path is None or pt > latest_path):
                latest, latest_path = t, pt
    if latest is None or "KERBEROS_V4" not in str(latest).split("\r\n")[0].upper():
        return True
    return re.search(r"\r\n235[ -]ADAT=[A-Za-z0-9+/=]+", str(node)) is not None

def selected_mlsx_facts(node):
    """The facts MLST/MLSD may return now (RFC 3659 7.9): the list of the latest 'MLST OPTS' reply; None before any (the spec only says that the facts
    marked '*' in FEAT 'will be included', it does not forbid others)."""
    root = session_root(node)
    opts = root.find_all_trees(NonTerminal("<r200_opts_mlst>"))
    if opts:
        text = str(opts[-1]).strip()
        return set(n.lower() for n in text[len("200 MLST OPTS"):].replace("\r\n", "").strip().split(";") if n)
    return None

def mlsx_facts_ok(node):
    selected = selected_mlsx_facts(node)
    if selected is None:
        return True
    names = [str(f).split("=", 1)[0].lower() for f in node.find_all_trees(NonTerminal("<fact>"))]
    return all(n in selected for n in names)

def rfc2640_shown(node):
    """The session showed RFC 2640 support: FEAT lists UTF8 or LANG, or OPTS UTF8 was answered 200."""
    root = session_root(node)
    if feat_labels(node) & {"UTF8", "LANG"}:
        return True
    return any(reply_code_of(t) == "200" and "UTF8" in str(t).split("\r\n")[0].upper() for t in root.find_all_trees(NonTerminal("<ex_opts_x>")))

def opts_bad_after_feat(node):
    """RFC 2389 4 / RFC 3659 7.9: OPTS UTF8 ... is recognized once FEAT lists UTF8: any reply but 200 is wrong."""
    first = str(node).split("\r\n")[0].upper()
    return "UTF8" in first and "UTF8" in feat_labels(node) and reply_code_of(node) != "200"

def logged_in_before(node):
    """The session was logged in earlier and no REIN followed since (RFC 959 4.1.1: a new USER 'flushes' the login information, but a server may keep the
    old login until PASS: a command in the awaiting-PASS state is then answered like in the logged-in state)."""
    root = session_root(node)
    here = tree_path(node)
    mains = [p for p in (tree_path(t) for t in root.find_all_trees(NonTerminal("<state_main>"))) if p < here]
    if not mains:
        return False
    last = max(mains)
    for n in ("<ex_rein_a>", "<ex_rein_120>"):
        for t in root.find_all_trees(NonTerminal(n)):
            if last < tree_path(t) < here:
                return False
    return True

def unauth_reply_ok(node, table, no502=False):
    """A command before login is answered with one of the table's codes; after an earlier login (re-issued USER) the replies of the logged-in
    state are accepted (no502: the command is a mandatory one independent of the file system, RFC 5797 2.4: not 502 either)."""
    code = reply_code_of(node)
    return code in table.split(",") or (logged_in_before(node) and not (no502 and code == "502"))

def prelogin(node):
    """The exchange is offered in a state before login (RFC 3659 7.9: OPTS MLST need not be accepted before authentication)."""
    p = node.parent
    return p is not None and str(p.symbol) in ("<state_user>", "<state_pass>", "<state_acct>", "<idle_user>", "<idle_pass>", "<idle_acct>", "<closing_user>", "<closing_pass>", "<closing_acct>")

def feat_lang_tags(node):
    tags = set()
    for t in session_root(node).find_all_trees(NonTerminal("<feat_lang_tag>")):
        tags.add(str(t).rstrip("*").lower())
    return tags

def last_feat_lang_tag(node):
    """A language tag the latest FEAT LANG line advertises (RFC 2640 4.3); 'en' before any."""
    trees = session_root(node).find_all_trees(NonTerminal("<feat_lang_tag>"))
    if not trees:
        return "en"
    return str(trees[-1]).rstrip("*")

def lang_bad_after_feat(node):
    """RFC 2640 4.2: lang-ok MUST be sent if the server can support some form of the tag: a LANG without tag, or with a tag the FEAT LANG line
    advertises, is answered 200 once FEAT advertised LANG."""
    first = str(node).split("\r\n")[0].split(" ")
    if len(first) > 2:
        return False
    if len(first) == 1:
        if not rfc2640_shown(node):
            return False
    elif "LANG" not in feat_labels(node) or first[1].lower() not in feat_lang_tags(node):
        return False
    return reply_code_of(node) != "200"

def rest_denied_though_advertised(node):
    """RFC 3659 5.4: a REST form answered 502 (the well-formed REST also 500) although a FEAT reply listed REST STREAM."""
    return "REST STREAM" in feat_labels(node) and reply_code_of(node) == "502"

def epsv_shown(node):
    """RFC 2428 3: the session showed that the server implements EPSV (before this exchange): FEAT lists it, EPSV / EPSV ALL was answered 229 / 2yz,
    EPSV was answered 522, or EPSV with a protocol argument was answered 229."""
    root = session_root(node)
    return "EPSV" in feat_labels(node) or any(t is not node for n in ("<ex_epsv_a>", "<ex_epsv_all_a>") for t in root.find_all_trees(NonTerminal(n))) \
        or any(t is not node and reply_code_of(t) in ("229", "522") for n in ("<ex_epsv_b>", "<ex_epsv_unsupported_x>", "<ex_epsv_unsupported_y>") for t in root.find_all_trees(NonTerminal(n)))

def eprt_shown(node):
    root = session_root(node)
    return "EPRT" in feat_labels(node) or any(len(root.find_all_trees(NonTerminal(n))) > 0 for n in ("<ex_eprt_v4_a>", "<ex_eprt_v6_a>", "<ex_eprt_v4_delim_a>", "<ex_eprt_v6_delim_a>"))

def pbsz_reply_ok(node):
    """RFC 2228 3 PBSZ: a 200 reply that carries 'PBSZ=n' names a size smaller than the requested one; once an earlier reply showed the
    server's limit n, a later request above n is answered 200 with 'PBSZ=' (the size the server uses)."""
    text = str(node)
    m = re.match(r"(?i)PBSZ ([0-9]+)", text)
    r = re.search(r"\r\n200[ -].*PBSZ=([0-9]+)", text)
    if m and r and not int(r.group(1)) < int(m.group(1)):
        return False
    if m and reply_code_of(node) == "200" and not r:
        limits = []
        for t in session_root(node).find_all_trees(NonTerminal("<ex_pbsz_x>")):
            if t is node:
                continue
            q = re.search(r"\r\n200[ -].*PBSZ=([0-9]+)", str(t))
            if q:
                limits.append(int(q.group(1)))
        if limits and int(m.group(1)) > min(limits):
            return False
    return True

def blk_len(count):
    """RFC 959 3.4.2: the 16-bit byte count of a block header (two characters, high byte first); 0 for anything else."""
    t = str(count)
    return (ord(t[0]) << 8) | ord(t[1]) if len(t) == 2 else 0

def one_len(count):
    """RFC 959 3.4.3 / Appendix I: a one byte count field."""
    t = str(count)
    return ord(t[0]) if len(t) == 1 else 0

def pages_ok_stream(data, final):
    """RFC 959 Appendix I / 3.1.2.3: a stream of pages. Last Page (type 0): header length 4, data length 0, the last page of the data; Simple Page (1):
    header length 4; Descriptor Page (2): header length >= 4; Access Controlled Page (3): header length 5. A page is header length, page index, data length,
    page type, the rest of the header, the data. `final`: the end of the data was flagged (EOF), so the Last Page must be there."""
    i, n = 0, len(data)
    while i < n:
        if n - i < 4:
            return not final
        hlen, dlen, ptype = ord(data[i]), ord(data[i + 2]), ord(data[i + 3])
        if hlen < 4:
            return False
        if ptype == 0:
            return hlen == 4 and dlen == 0 and i + 4 == n
        if ptype not in (1, 2, 3) or (ptype == 1 and hlen != 4) or (ptype == 3 and hlen != 5):
            return False
        if i + hlen + dlen > n:
            return not final
        i += hlen + dlen
    return not final

def pages_ok_blocks(text):
    """RFC 959 3.4.2 + Appendix I: the data of the blocks (the marker blocks apart) carry a page stream."""
    data, i, final = [], 0, False
    while i < len(text):
        if len(text) - i < 3:
            return True
        desc, cnt = ord(text[i]), (ord(text[i + 1]) << 8) | ord(text[i + 2])
        body = text[i + 3:i + 3 + cnt]
        i += 3 + cnt
        if not desc & 0x10:
            data.append(body)
        if desc & 0x40:
            final = True
    return pages_ok_stream("".join(data), final)

def pages_ok_compressed(text):
    """RFC 959 3.4.3 + Appendix I: the compressed items (regular strings, replicated bytes, escapes) carry a page stream (a filler item: not decided)."""
    out, i, final = [], 0, False
    while i < len(text):
        b = ord(text[i])
        if b == 0:
            if i + 1 >= len(text):
                return True
            d = ord(text[i + 1])
            i += 2
            if d & 0x10:
                if i >= len(text):
                    return True
                i += 1 + ord(text[i])
            if d & 0x40:
                final = True
        elif b < 0x80:
            out.append(text[i + 1:i + 1 + b])
            i += 1 + b
        elif b < 0xc0:
            out.append(text[i + 1:i + 2] * (b & 0x3f))
            i += 2
        else:
            return True
    return pages_ok_stream("".join(out), final)

def pg_count2(page):
    """The 16-bit byte count of a block that carries exactly this page."""
    n = len(str(page))
    return chr(n >> 8) + chr(n & 255)

def pg_count1(page):
    """The one byte count of a compressed regular string that carries exactly this page."""
    return chr(len(str(page)))

def small_count(low=1, high=32):
    """A short count for the sent data blocks, as the two bytes of a 16-bit field."""
    return "\x00" + chr(random.randint(low, high))

def text_utf8_ok(node):
    """RFC 2640 4.1: once LANG was answered 200, reply text is UTF-8."""
    if str(node).isascii():
        return True
    root = session_root(node)
    if not any(reply_code_of(t) == "200" for t in root.find_all_trees(NonTerminal("<ex_lang_x>"))):
        return True
    try:
        str(node).encode("latin-1").decode("utf-8")
        return True
    except Exception:
        return False

def feat_mlst_facts(node):
    """The fact names of the latest MLST feature line of the session (RFC 3659 7.8), as an OPTS MLST fact list; 'size;' before any."""
    root = session_root(node)
    trees = [t for symbol in ("<feat_mlst>",) for t in root.find_all_trees(NonTerminal(symbol))]
    if not trees:
        return "size;"
    text = str(trees[-1]).strip()
    names = [n.rstrip("*") for n in text.split(" ", 1)[1].replace("\r\n", "").split(";") if n] if " " in text else []
    return "".join(n + ";" for n in names) or "size;"

def security_exchange_done(node):
    """RFC 2228 5.2: a protected reply is sent only if a security data exchange has succeeded (235 earlier in the session)."""
    return len(session_root(node).find_all_trees(NonTerminal("<r235>"))) > 0

def feat_covers_use(node):
    """RFC 2389 / 3659 / 2640 / 2228: a FEAT reply lists every extension the session already used successfully."""
    root = session_root(node)
    labels = feat_labels(node)
    uses = (("<r213_mdtm>", "MDTM"), ("<r213_size>", "SIZE"), ("<r250_mlst>", "MLST"))
    return all(label in labels for symbol, label in uses if root.find_all_trees(NonTerminal(symbol)))

# ============================== SESSION: states (RFC 959 4.1, 4.2, 5.4; RFC 2228 9) ====================
# <start>: the control connection is open; the server sends the greeting (RFC 959 5.4: 120 then 220, 220, or 421).
<start> ::= <state_greeting>  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
<state_greeting> ::= <ex_greeting_220> <state_user> | <ex_greeting_120> <state_user> | <ex_greeting_421> <state_closed>  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
<ex_greeting_220> ::= <Server:r220>  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
<ex_greeting_120> ::= <Server:r120> <Server:r220>  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
<ex_greeting_421> ::= <Server:r421>  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
# RFC 959 4.1.1/4.2: the control connection closes after QUIT 221 or 421; nothing follows.
<state_closed> ::= ''  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
# The server closing a prepared but unused data connection (on its own initiative) is accepted between two exchanges in every state that holds one.
<ev_data_closed> ::= <SocketControlServer:close_data>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# RFC 4217 4: after AUTH TLS 234 a TLS handshake follows; that layer is another protocol (TODO in REPORT.md).
<state_tls> ::= ''  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9
# After an accepted MODE B/C, STRU R/P or TYPE E the data formats of those modes are not modeled (TODO below): the session ends here.
<state_unmodeled_data> ::= ''  # RFC 959 4.1, 4.2, 5.4 states and sequencing; RFC 2228 9

# ============================== SHARED FIELDS =============================================================
# RFC 959 5.3.1: <CRLF> end of line (Telnet NVT, RFC 854); <SP> separates code and argument.
<crlf> ::= '\r\n'  # RFC 959 5.3.1 <CRLF>, <SP>; RFC 854
<sp> ::= ' '  # RFC 959 5.3.1 <CRLF>, <SP>; RFC 854
# RFC 959 5.3.2: <char> ::= any of the 128 ASCII characters except <CR> and <LF>; <string> ::= <char> | <char><string>
<string> ::= r'[\x00-\x09\x0b\x0c\x0e-\x7f]+'  # RFC 959 5.3.2 argument syntax (errata 3039)
# RFC 959 5.3.2: <pathname> ::= <string>; RFC 2640 3.1: pathnames may be UTF-8 (8-bit clean control connection).
# Sent pathnames contain neither a CR nor a lone IAC (0xff): both are sent only in their Telnet-escaped forms (<target_special>);
# the received form <pathname_nvt> accepts the escaped forms too (RFC 854: CR NUL, IAC IAC; RFC 2640 3.1; RFC 3659 2.2).
# RFC 2640 3.1: pathname = 1*(%x01..%xFF): the shared rule is derived from it by the NVT framing (RFC 854: a CR is sent as CR NUL, IAC doubled, a bare LF/CR would end the line)
<pathname> ::= r'[\x01-\x09\x0b\x0c\x0e-\x7f\x80-\xfe]+'  # RFC 959 5.3.2 argument syntax (errata 3039)
<pathname_nvt> ::= (r'[\x01-\x09\x0b\x0c\x0e-\x7f\x80-\xfe]' | '\r\x00\n' | '\r\x00' | '\xff\xff')+  # RFC 959 5.4
# RFC 959 5.3.2: <pr-string> ::= printable characters, any ASCII code 33 through 126 (restart marker, RFC 959 3.4.2 no space)
<pr_string> ::= r'[\x21-\x7e]+'  # RFC 959 5.3.2 argument syntax (errata 3039)
# a printable word that starts with a non-digit: never a decimal integer
<non_numeric> ::= r'[\x21-\x2f\x3a-\x7e][\x21-\x7e]*'  # RFC 959 5.3.2 argument syntax (errata 3039)
# RFC 959 5.3.2 with RFC 959 errata 3039: <number> ::= any decimal integer 0 through 255
<number> ::= r'(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])'  # RFC 959 5.3.2 argument syntax (errata 3039)
<decimal_integer> ::= r'[0-9]+'  # RFC 959 5.3.2 argument syntax (errata 3039)
# target resources of the test setup (settings above); targets named by earlier replies come from those replies
<target_file> ::= <pathname> := random.choice(FTP_FILES)  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_dir> ::= <pathname> := random.choice(FTP_DIRS)  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_new> ::= <pathname> := new_name()  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_fixed_dir> ::= <pathname> := random.choice(FTP_FIXED_DIRS)  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
# RFC 2640 3.1: one SP separates command and pathname, a further SP belongs to the pathname; CR in a pathname is sent as CR NUL;
# RFC 3659 2.2: IAC (255) in a pathname is doubled
<target_sp> ::= ' ' <target_dir>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_cr> ::= <pathname> '\r\x00' <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
# RFC 2640 3.1 example: foo<CR><NUL><LF>boo.bar
<target_cr_lf> ::= <pathname> '\r\x00\n' <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
# RFC 3659 6 TVFS: slash separated, fully qualified or relative names with ".."
<target_tvfs> ::= '/' <target_file> | '/' <target_dir> | <target_dir> '/..' | <target_dir> '/../' <target_file>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_iac> ::= <pathname> b'\xff\xff' <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
<target_any> ::= <target_file> | <target_dir> | <target_new> | <pathname> | <target_pwd> | <target_mkd> | <target_nlst> | <target_mlsd> | <target_tvfs>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
# the Telnet / pathname encoding forms apply to every pathname argument: they are sent in one exchange of their own (CWD)
<target_special> ::= <target_cr> | <target_iac>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
# targets that earlier replies name are taken from those replies: the directory of the last 257 reply, the file name of the last STOU reply
<target_pwd> ::= <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
where forall <t> in <target_pwd>: <t> == last_pwd_path(<t>)  # RFC 959 5.4: the target is taken from the last 257 reply
<target_stou> ::= <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
where forall <t> in <target_stou>: <t> == last_stou_name(<t>)  # RFC 1123 4.1.2.9: the target is the file named by the STOU reply
<target_mkd> ::= <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
where forall <t> in <target_mkd>: <t> == last_mkd_path(<t>)
<target_nlst> ::= <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
where forall <t> in <target_nlst>: <t> == last_nlst_name(<t>)
<target_mlsd> ::= <pathname>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)
where forall <t> in <target_mlsd>: <t> == last_mlsx_name(<t>)
<target_dir_or_any> ::= <target_dir> | <target_new> | <pathname> | <target_pwd> | <target_mkd> | <target_nlst> | <target_mlsd>  # RFC 959 5.3.2 <pathname>; RFC 2640 3.1; RFC 3659 2.2 (target resources of the setup)

# RFC 959 5.3: command codes are case-insensitive (RETR Retr retr ReTr rETr); one nonterminal per command code.
<kw_user> ::= 'USER' | 'user' | 'UsEr'  # RFC 959 5.3: command code, case-insensitive
<kw_pass> ::= 'PASS' | 'pass' | 'PaSs'  # RFC 959 5.3: command code, case-insensitive
<kw_acct> ::= 'ACCT' | 'acct' | 'AcCt'  # RFC 959 5.3: command code, case-insensitive
<kw_cwd> ::= 'CWD' | 'cwd' | 'CwD'  # RFC 959 5.3: command code, case-insensitive
<kw_cdup> ::= 'CDUP' | 'cdup' | 'CdUp'  # RFC 959 5.3: command code, case-insensitive
<kw_smnt> ::= 'SMNT' | 'smnt' | 'SmNt'  # RFC 959 5.3: command code, case-insensitive
<kw_quit> ::= 'QUIT' | 'quit' | 'QuIt'  # RFC 959 5.3: command code, case-insensitive
<kw_rein> ::= 'REIN' | 'rein' | 'ReIn'  # RFC 959 5.3: command code, case-insensitive
<kw_port> ::= 'PORT' | 'port' | 'PoRt'  # RFC 959 5.3: command code, case-insensitive
<kw_pasv> ::= 'PASV' | 'pasv' | 'PaSv'  # RFC 959 5.3: command code, case-insensitive
<kw_type> ::= 'TYPE' | 'type' | 'TyPe'  # RFC 959 5.3: command code, case-insensitive
<kw_stru> ::= 'STRU' | 'stru' | 'StRu'  # RFC 959 5.3: command code, case-insensitive
<kw_mode> ::= 'MODE' | 'mode' | 'MoDe'  # RFC 959 5.3: command code, case-insensitive
<kw_retr> ::= 'RETR' | 'retr' | 'ReTr'  # RFC 959 5.3: command code, case-insensitive
<kw_stor> ::= 'STOR' | 'stor' | 'StOr'  # RFC 959 5.3: command code, case-insensitive
<kw_stou> ::= 'STOU' | 'stou' | 'StOu'  # RFC 959 5.3: command code, case-insensitive
<kw_appe> ::= 'APPE' | 'appe' | 'ApPe'  # RFC 959 5.3: command code, case-insensitive
<kw_allo> ::= 'ALLO' | 'allo' | 'AlLo'  # RFC 959 5.3: command code, case-insensitive
<kw_rest> ::= 'REST' | 'rest' | 'ReSt'  # RFC 959 5.3: command code, case-insensitive
<kw_rnfr> ::= 'RNFR' | 'rnfr' | 'RnFr'  # RFC 959 5.3: command code, case-insensitive
<kw_rnto> ::= 'RNTO' | 'rnto' | 'RnTo'  # RFC 959 5.3: command code, case-insensitive
<kw_abor> ::= 'ABOR' | 'abor' | 'AbOr'  # RFC 959 5.3: command code, case-insensitive
<kw_dele> ::= 'DELE' | 'dele' | 'DeLe'  # RFC 959 5.3: command code, case-insensitive
<kw_rmd> ::= 'RMD' | 'rmd' | 'RmD'  # RFC 959 5.3: command code, case-insensitive
<kw_mkd> ::= 'MKD' | 'mkd' | 'MkD'  # RFC 959 5.3: command code, case-insensitive
<kw_pwd> ::= 'PWD' | 'pwd' | 'PwD'  # RFC 959 5.3: command code, case-insensitive
<kw_list> ::= 'LIST' | 'list' | 'LiSt'  # RFC 959 5.3: command code, case-insensitive
<kw_nlst> ::= 'NLST' | 'nlst' | 'NlSt'  # RFC 959 5.3: command code, case-insensitive
<kw_site> ::= 'SITE' | 'site' | 'SiTe'  # RFC 959 5.3: command code, case-insensitive
<kw_syst> ::= 'SYST' | 'syst' | 'SySt'  # RFC 959 5.3: command code, case-insensitive
<kw_stat> ::= 'STAT' | 'stat' | 'StAt'  # RFC 959 5.3: command code, case-insensitive
<kw_help> ::= 'HELP' | 'help' | 'HeLp'  # RFC 959 5.3: command code, case-insensitive
<kw_noop> ::= 'NOOP' | 'noop' | 'NoOp'  # RFC 959 5.3: command code, case-insensitive
<kw_feat> ::= 'FEAT' | 'feat' | 'FeAt'  # RFC 959 5.3: command code, case-insensitive
<kw_opts> ::= 'OPTS' | 'opts' | 'OpTs'  # RFC 959 5.3: command code, case-insensitive
<kw_eprt> ::= 'EPRT' | 'eprt' | 'EpRt'  # RFC 959 5.3: command code, case-insensitive
<kw_epsv> ::= 'EPSV' | 'epsv' | 'EpSv'  # RFC 959 5.3: command code, case-insensitive
<kw_mdtm> ::= 'MDTM' | 'mdtm' | 'MdTm'  # RFC 959 5.3: command code, case-insensitive
<kw_size> ::= 'SIZE' | 'size' | 'SiZe'  # RFC 959 5.3: command code, case-insensitive
<kw_mlst> ::= 'MLST' | 'mlst' | 'MlSt'  # RFC 959 5.3: command code, case-insensitive
<kw_mlsd> ::= 'MLSD' | 'mlsd' | 'MlSd'  # RFC 959 5.3: command code, case-insensitive
<kw_lang> ::= 'LANG' | 'lang' | 'LaNg'  # RFC 959 5.3: command code, case-insensitive
<kw_auth> ::= 'AUTH' | 'auth' | 'AuTh'  # RFC 959 5.3: command code, case-insensitive
<kw_adat> ::= 'ADAT' | 'adat' | 'AdAt'  # RFC 959 5.3: command code, case-insensitive
<kw_pbsz> ::= 'PBSZ' | 'pbsz' | 'PbSz'  # RFC 959 5.3: command code, case-insensitive
<kw_prot> ::= 'PROT' | 'prot' | 'PrOt'  # RFC 959 5.3: command code, case-insensitive
<kw_ccc> ::= 'CCC' | 'ccc' | 'CcC'  # RFC 959 5.3: command code, case-insensitive
<kw_mic> ::= 'MIC' | 'mic' | 'MiC'  # RFC 959 5.3: command code, case-insensitive
<kw_conf> ::= 'CONF' | 'conf' | 'CoNf'  # RFC 959 5.3: command code, case-insensitive
<kw_enc> ::= 'ENC' | 'enc' | 'EnC'  # RFC 959 5.3: command code, case-insensitive
<kw_xcup> ::= 'XCUP' | 'xcup' | 'XcUp'  # RFC 959 5.3: command code, case-insensitive
<kw_xcwd> ::= 'XCWD' | 'xcwd' | 'XcWd'  # RFC 959 5.3: command code, case-insensitive
<kw_xmkd> ::= 'XMKD' | 'xmkd' | 'XmKd'  # RFC 959 5.3: command code, case-insensitive
<kw_xpwd> ::= 'XPWD' | 'xpwd' | 'XpWd'  # RFC 959 5.3: command code, case-insensitive
<kw_xrmd> ::= 'XRMD' | 'xrmd' | 'XrMd'  # RFC 959 5.3: command code, case-insensitive

# ============================== REQUESTS ===================================================================
# ---- USER/PASS/ACCT: values the server checks against its configuration (RFC 959 4.1.1, 5.3.1).
# Valid requests send only the configured value; wrong requests send only wrong values.
<username> ::= <string>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<password> ::= <string>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<account_information> ::= <string>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<valid_username> ::= <username> := FTP_USER  # RFC 959 4.1.1, 5.3.1, 5.4 login
<valid_password> ::= <password> := FTP_PASS  # RFC 959 4.1.1, 5.3.1, 5.4 login
<valid_account> ::= <account_information> := FTP_ACCT  # RFC 959 4.1.1, 5.3.1, 5.4 login
<wrong_account> ::= <account_information> := wrong_value(FTP_ACCT)  # RFC 959 4.1.1, 5.3.1, 5.4 login
<wrong_username> ::= <username> := wrong_value(FTP_USER)  # RFC 959 4.1.1, 5.3.1, 5.4 login
<wrong_password> ::= <password> := wrong_value(FTP_PASS)  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_valid> ::= <kw_user> <sp> <valid_username> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_wrong> ::= <kw_user> <sp> <wrong_username> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_pass_valid> ::= <kw_pass> <sp> <valid_password> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_pass_wrong> ::= <kw_pass> <sp> <wrong_password> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_acct_valid> ::= <kw_acct> <sp> <valid_account> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_acct_wrong> ::= <kw_acct> <sp> <wrong_account> <crlf>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_acct_noseq> ::= <req_acct_valid>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_acct_noseq_wrong> ::= <req_acct_wrong>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# ---- CWD CDUP SMNT QUIT REIN (RFC 959 4.1.1, 5.3.1)
<req_cwd> ::= <kw_cwd> <sp> <target_dir_or_any> <crlf>  # RFC 959 4.1.1, 5.4
<req_cwd_special> ::= <kw_cwd> <sp> <target_special> <crlf>  # RFC 959 4.1.1, 5.4
# RFC 2640 3.1: a further SP after the separating SP belongs to the pathname (the name " sub" does not exist: no 250)
# RFC 2640 3.1 example: the NUL after the CR is dropped and a LF follows: a server that splits the line there answers twice
<req_cwd_cr_lf> ::= <kw_cwd> <sp> <target_cr_lf> <crlf>  # RFC 959 4.1.1, 5.4
<req_cwd_sp> ::= <kw_cwd> <sp> <target_sp> <crlf>  # RFC 959 4.1.1, 5.4
# violates RFC 3659 2.2 / RFC 854: a lone IAC in a pathname must be doubled
<req_cwd_iac_lone> ::= <kw_cwd> <sp> <pathname> b'\xff' <pathname> <crlf>  # RFC 959 4.1.1, 5.4
# violates RFC 2640 3.1 / RFC 854: a CR in a pathname must be sent as CR NUL
<req_cwd_cr_bare> ::= <kw_cwd> <sp> <pathname> '\r' 'x' <pathname> <crlf>  # RFC 959 4.1.1, 5.4
<req_cdup> ::= <kw_cdup> <crlf>  # RFC 959 4.1.1, 5.4
<req_smnt> ::= <kw_smnt> <sp> <target_any> <crlf>  # RFC 959 4.1.1, 5.4
<req_quit> ::= <kw_quit> <crlf>  # RFC 959 4.1.1, 5.4
<req_rein> ::= <kw_rein> <crlf>  # RFC 959 4.1.1, 5.4
# ---- Transfer parameters (RFC 959 3.1, 5.3.1, 5.3.2)
# <host-port> ::= <host-number>,<port-number> ; <host-number> ::= <number>,<number>,<number>,<number> ; <port-number> ::= <number>,<number>
<host_number> ::= <number> ',' <number> ',' <number> ',' <number>  # RFC 959 4.1.2, 5.3.2, 5.4
<port_number> ::= <number> ',' <number>  # RFC 959 4.1.2, 5.3.2, 5.4
<host_port> ::= <host_number> ',' <port_number>  # RFC 959 4.1.2, 5.3.2, 5.4
# the address and port the data listener of Fandango has (settings): one leaf per number, generated from the settings
<active_ip_1> ::= <number> := ip_octet(0)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_ip_2> ::= <number> := ip_octet(1)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_ip_3> ::= <number> := ip_octet(2)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_ip_4> ::= <number> := ip_octet(3)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_port_hi> ::= <number> := str(FTP_ACTIVE_PORTS[0] // 256)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_port_lo> ::= <number> := str(random.choice(FTP_ACTIVE_PORTS) % 256)  # RFC 959 4.1.2, 5.3.2, 5.4
<active_host_number> ::= <active_ip_1> ',' <active_ip_2> ',' <active_ip_3> ',' <active_ip_4>  # RFC 959 4.1.2, 5.3.2, 5.4
<active_port_number> ::= <active_port_hi> ',' <active_port_lo>  # RFC 959 4.1.2, 5.3.2, 5.4
<active_host_port> ::= <active_host_number> ',' <active_port_number>  # RFC 959 4.1.2, 5.3.2, 5.4
<req_port> ::= <kw_port> <sp> <active_host_port> <crlf>  # RFC 959 4.1.2, 5.3.2, 5.4
# violation of the <number> range of RFC 959 5.3.2 (a component above 255): the receiver cannot be told from nothing else
<req_port_out_of_range> ::= <kw_port> <sp> <active_host_number> ',' '300,' <number> <crlf>  # RFC 959 4.1.2, 5.3.2, 5.4
<req_pasv> ::= <kw_pasv> <crlf>  # RFC 959 4.1.2, 5.3.2, 5.4
# violate RFC 959 5.3.1: PASV, PWD, CCC, STOU take no argument
<req_pasv_arg> ::= <kw_pasv> <sp> <string> <crlf>  # RFC 959 4.1.2, 5.3.2, 5.4
<req_pwd_arg> ::= <kw_pwd> <sp> <string> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stou_arg> ::= <kw_stou> <sp> <string> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# TYPE (RFC 959 3.1.1, 5.3.2): <type-code> ::= A [<sp> <form-code>] | E [<sp> <form-code>] | I | L <sp> <byte-size>
<ch_a> ::= 'A' | 'a'  # RFC 959 3.1.1, 5.3.2
<ch_e> ::= 'E' | 'e'  # RFC 959 3.1.1, 5.3.2
<ch_i> ::= 'I' | 'i'  # RFC 959 3.1.1, 5.3.2
<ch_l> ::= 'L' | 'l'  # RFC 959 3.1.1, 5.3.2
<form_n> ::= 'N' | 'n'  # RFC 959 3.1.1, 5.3.2
<form_t> ::= 'T' | 't'  # RFC 959 3.1.1, 5.3.2
<form_c> ::= 'C' | 'c'  # RFC 959 3.1.1, 5.3.2
<form_code> ::= <form_n> | <form_t> | <form_c>  # RFC 959 3.1.1, 5.3.2
<byte_size_8> ::= '8'  # RFC 959 3.1.1, 5.3.2
<byte_size_other> ::= r'(?!8$)(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])'  # RFC 959 3.1.1, 5.3.2
<type_a_plain> ::= <ch_a> | <ch_a> <sp> <form_n>  # RFC 959 3.1.1, 5.3.2
<type_a_form> ::= <ch_a> <sp> <form_t> | <ch_a> <sp> <form_c>  # RFC 959 3.1.1, 5.3.2
<type_e> ::= <ch_e> | <ch_e> <sp> <form_code>  # RFC 959 3.1.1, 5.3.2
<type_i> ::= <ch_i>  # RFC 959 3.1.1, 5.3.2
<type_l8> ::= <ch_l> <sp> <byte_size_8>  # RFC 959 3.1.1, 5.3.2
<type_l_other> ::= <ch_l> <sp> <byte_size_other>  # RFC 959 3.1.1, 5.3.2
# RFC 959 3.1.1.1, 3.1.1.5.1, RFC 1123 4.1.2.1: TYPE A, TYPE A N, TYPE I and TYPE L 8 must be accepted
<type_mandatory> ::= <type_a_plain> | <type_i> | <type_l8>  # RFC 959 3.1.1, 5.3.2
<type_optional> ::= <type_a_form> | <type_l_other>  # RFC 959 3.1.1, 5.3.2
<req_type_mandatory> ::= <kw_type> <sp> <type_mandatory> <crlf>  # RFC 959 3.1.1, 5.3.2
<req_type_optional> ::= <kw_type> <sp> <type_optional> <crlf>  # RFC 959 3.1.1, 5.3.2
<req_type_ebcdic> ::= <kw_type> <sp> <type_e> <crlf>  # RFC 959 3.1.1, 5.3.2
# violates RFC 959 3.1.1: TYPE L has an obligatory second parameter
# violates RFC 959 5.3.2: <type-code> ::= A | E | I | L ... (unknown code, unknown form code, missing code)
<req_type_invalid> ::= <kw_type> <sp> r'[B-DF-HJ-KM-Zb-df-hj-km-z]' <crlf> | <kw_type> <sp> <ch_a> <sp> r'[ABD-MO-SU-Zabd-mo-su-z]' <crlf> | <kw_type> <crlf>  # RFC 959 3.1.1, 5.3.2
<req_type_l_nosize> ::= <kw_type> <sp> <ch_l> <crlf>  # RFC 959 3.1.1, 5.3.2
# violates RFC 959 3.1.1.4: the byte size is a decimal integer
<req_type_l_nonnumeric> ::= <kw_type> <sp> <ch_l> <sp> <non_numeric> <crlf>  # RFC 959 3.1.1, 5.3.2
# STRU / MODE (RFC 959 3.1.2, 3.4, 5.3.2): <structure-code> ::= F | R | P ; <mode-code> ::= S | B | C
<stru_f> ::= 'F' | 'f'  # RFC 959 3.1.2, 3.4, 5.3.2
<stru_r> ::= 'R' | 'r'  # RFC 959 3.1.2, 3.4, 5.3.2
<stru_p> ::= 'P' | 'p'  # RFC 959 3.1.2, 3.4, 5.3.2
<mode_s> ::= 'S' | 's'  # RFC 959 3.1.2, 3.4, 5.3.2
<mode_b> ::= 'B' | 'b'  # RFC 959 3.1.2, 3.4, 5.3.2
<mode_c> ::= 'C' | 'c'  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.1: STRU File and MODE Stream are accepted by every host; record structure only by hosts supporting it (RFC 1123 4.1.2.13)
<req_stru_file> ::= <kw_stru> <sp> <stru_f> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
# violates RFC 959 5.3.2: <structure-code> ::= F | R | P ; <mode-code> ::= S | B | C
<req_stru_invalid> ::= <kw_stru> <sp> r'[A-EG-OQ-Qa-eg-oq-qs-zS-Z]' <crlf> | <kw_stru> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_mode_invalid> ::= <kw_mode> <sp> r'[AD-RT-Zad-rt-z]' <crlf> | <kw_mode> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_stru_r> ::= <kw_stru> <sp> <stru_r> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_stru_p> ::= <kw_stru> <sp> <stru_p> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_mode_stream> ::= <kw_mode> <sp> <mode_s> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_mode_b> ::= <kw_mode> <sp> <mode_b> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
<req_mode_c> ::= <kw_mode> <sp> <mode_c> <crlf>  # RFC 959 3.1.2, 3.4, 5.3.2
# ---- File action commands (RFC 959 4.1.3, 5.3.1)
<req_retr> ::= <kw_retr> <sp> <target_file> <crlf> | <kw_retr> <sp> <target_stou> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_retr_any> ::= <kw_retr> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# a file that does not exist (the refusal 550 with a prepared data connection)
<req_retr_missing> ::= <kw_retr> <sp> <target_new> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stor> ::= <kw_stor> <sp> <target_new> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stor_existing> ::= <kw_stor> <sp> <target_file> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stou> ::= <kw_stou> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# violate RFC 959 4.1.3 / 5.3.1: RETR, STOR, APPE, RNFR, RMD, DELE, REST and ALLO carry an argument
<req_retr_noarg> ::= <kw_retr> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stor_noarg> ::= <kw_stor> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_appe_noarg> ::= <kw_appe> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rnfr_noarg> ::= <kw_rnfr> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_allo_noarg> ::= <kw_allo> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rest_noarg> ::= <kw_rest> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_mkd_noarg> ::= <kw_mkd> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rmd_noarg> ::= <kw_rmd> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_dele_noarg> ::= <kw_dele> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_noarg> ::= <req_appe_noarg> | <req_rnfr_noarg> | <req_mkd_noarg> | <req_rmd_noarg> | <req_dele_noarg>  # RFC 959 5.4
# ALLO and REST without argument: the spec defines no reaction (every reply); RETR and STOR are mandatory commands (RFC 5797 2.4): no 502
<req_noarg_m> ::= <req_allo_noarg> | <req_rest_noarg>  # RFC 959 5.4
<req_noarg_rs> ::= <req_retr_noarg> | <req_stor_noarg>  # RFC 959 5.4
<req_appe> ::= <kw_appe> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# ALLO <SP> <decimal-integer> [<SP> R <SP> <decimal-integer>]
<req_allo> ::= <kw_allo> <sp> <decimal_integer> <crlf> | <kw_allo> <sp> <decimal_integer> <sp> <rec_r> <sp> <decimal_integer> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<rec_r> ::= 'R' | 'r'  # RFC 959 4.1.3, Appendix II, 5.4
# violates RFC 959 4.1.3: the first ALLO argument is a decimal integer
<req_allo_nonnumeric> ::= <kw_allo> <sp> <non_numeric> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# violates RFC 959 5.3.1: the optional part is R SP <decimal-integer> (another letter, a missing or non-numeric record size)
<req_allo_bad_record> ::= <kw_allo> <sp> <decimal_integer> <sp> r'[A-QS-Za-qs-z]' <sp> <decimal_integer> <crlf> | <kw_allo> <sp> <decimal_integer> <sp> <rec_r> <crlf> | <kw_allo> <sp> <decimal_integer> <sp> <rec_r> <sp> <non_numeric> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# REST (RFC 959 4.1.3: <marker> ::= <pr-string>; RFC 3659 5.3: REST SP 1*DIGIT in STREAM mode)
<rest_offset> ::= <decimal_integer>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rest> ::= <kw_rest> <sp> <rest_offset> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# violates RFC 3659 5.3: in STREAM mode the REST parameter is 1*DIGIT (RFC 959 3.5 markers of other modes are printable strings)
<req_rest_nondigit> ::= <kw_rest> <sp> <non_numeric> <crlf> | <kw_rest> <sp> <digits_then_junk> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<digits_then_junk> ::= r'[0-9]+[\x21-\x2f\x3a-\x7e][\x21-\x7e]*'  # RFC 959 5.4
# violates RFC 959 3.4.2 / 5.3.2: a restart marker contains no space and only printable characters
<req_rest_space> ::= <kw_rest> <sp> <pr_string> ' ' <pr_string> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# violates RFC 959 3.5 / 5.3.2: restart marker information consists of printable characters (here a control character inside)
<req_rest_nonprintable> ::= <kw_rest> <sp> <pr_string> r'[\x01-\x09\x0b\x0c\x0e-\x1f\x7f]' <pr_string> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rnfr> ::= <kw_rnfr> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rnto> ::= <kw_rnto> <sp> <target_new> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# violates RFC 959 4.1.3: RNTO follows RNFR immediately (here no RNFR before)
<req_rnto_noseq> ::= <req_rnto>  # RFC 959 4.1.3, Appendix II, 5.4
<req_abor> ::= <kw_abor> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3 / RFC 854: Telnet IP and Synch (IAC DM) ahead of ABOR or STAT; RFC 1123 4.1.2.12: IP is allowed only with SYNCH
<telnet_ip_synch> ::= b'\xff\xf4\xff\xf2'  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<req_abor_ip> ::= <telnet_ip_synch> <kw_abor> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_stat_ip> ::= <telnet_ip_synch> <kw_stat> <crlf>  # RFC 959 4.1.3, 5.4
# violates RFC 1123 4.1.2.12 / RFC 959 4.1.3: IP without the SYNCH that must accompany it
# violate RFC 959 4.1.3: the command after REST / RNFR must be the transfer command / RNTO (here PWD)
<req_pwd_after_rest> ::= <req_pwd>  # RFC 959 4.1.3, Appendix II, 5.4
<req_pwd_after_rnfr> ::= <req_pwd>  # RFC 959 4.1.3, Appendix II, 5.4
<req_abor_ip_nosynch> ::= b'\xff\xf4' <kw_abor> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_dele> ::= <kw_dele> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rmd> ::= <kw_rmd> <sp> <target_dir_or_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_mkd> ::= <kw_mkd> <sp> <target_new> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 Appendix II: MKD of an existing directory is rejected
<req_mkd_existing> ::= <kw_mkd> <sp> <target_fixed_dir> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_pwd> ::= <kw_pwd> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_list> ::= <kw_list> <crlf> | <kw_list> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_nlst> ::= <kw_nlst> <crlf> | <kw_nlst> <sp> <target_any> <crlf>  # RFC 959 4.1.3, Appendix II, 5.4
<req_site> ::= <kw_site> <sp> <string> <crlf> | <kw_site> <sp> <site_help> <crlf> | <kw_site> <sp> <site_chmod> <crlf>  # RFC 959 4.1.3, 5.4
<site_help> ::= 'HELP' | 'help'  # RFC 959 4.1.3, 5.4
<site_chmod> ::= 'CHMOD ' <octal_mode> ' ' <target_any>  # RFC 959 4.1.3, 5.4
<octal_mode> ::= r'[0-7]{3}'  # RFC 959 4.1.3, 5.4
<req_syst> ::= <kw_syst> <crlf>  # RFC 959 4.1.3, 5.4
<req_stat> ::= <kw_stat> <crlf> | <kw_stat> <sp> <target_any> <crlf>  # RFC 959 4.1.3, 5.4
# RFC 959 4.1.3 HELP: the argument may be a command name (more specific information), SITE included, or free text
<help_command> ::= <kw_user> | <kw_pass> | <kw_acct> | <kw_cwd> | <kw_cdup> | <kw_smnt> | <kw_quit> | <kw_rein> | <kw_port> | <kw_pasv> | <kw_type> | <kw_stru> | <kw_mode> | <kw_retr> | <kw_stor> | <kw_stou> | <kw_appe> | <kw_allo> | <kw_rest> | <kw_rnfr> | <kw_rnto> | <kw_abor> | <kw_dele> | <kw_rmd> | <kw_mkd> | <kw_pwd> | <kw_list> | <kw_nlst> | <kw_site> | <kw_syst> | <kw_stat> | <kw_help> | <kw_noop> | <kw_feat> | <kw_opts> | <kw_eprt> | <kw_epsv> | <kw_mdtm> | <kw_size> | <kw_mlst> | <kw_mlsd> | <kw_lang> | <kw_auth> | <kw_adat> | <kw_pbsz> | <kw_prot> | <kw_ccc> | <kw_mic> | <kw_conf> | <kw_enc> | <kw_xcup> | <kw_xcwd> | <kw_xmkd> | <kw_xpwd> | <kw_xrmd>  # RFC 959 5.4
<help_free> ::= r'(?![A-Za-z]{3,4}(?![\s\S]))[\x00-\x09\x0b\x0c\x0e-\x7f]+'  # RFC 959 5.4
<req_help> ::= <kw_help> <crlf> | <kw_help> <sp> <help_command> <crlf> | <kw_help> <sp> <help_free> <crlf>  # RFC 959 4.1.3, 5.4
<req_noop> ::= <kw_noop> <crlf>  # RFC 959 4.1.3, 5.4
# violates RFC 854 (CR is followed by LF or NUL): a lone CR inside the line
<req_noop_bare_cr> ::= <kw_noop> '\r' 'x' <crlf>  # RFC 959 4.1.3, 5.4
# RFC 959 5.3: the server takes no action until the end of line code is received (the line arrives in two messages)
<req_noop_head> ::= <kw_noop>  # RFC 959 4.1.3, 5.4
<req_noop_tail> ::= <crlf>  # RFC 959 4.1.3, 5.4
# violates RFC 1123 4.1.2.12: a user-FTP MUST NOT send Telnet controls other than SYNCH and IP; the server must refuse (DONT/WONT)
# RFC 854: the option code is one byte (0-255): sent as a string below 128, as a bytes literal from 128 on (the control text is encoded as UTF-8 otherwise)
<telnet_opt> ::= r'[\x00-\x7f]'  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_opt_hi> ::= b'\x80' | b'\x81' | b'\x82' | b'\x83' | b'\x84' | b'\x85' | b'\x86' | b'\x87' | b'\x88' | b'\x89' | b'\x8a' | b'\x8b' | b'\x8c' | b'\x8d' | b'\x8e' | b'\x8f' | b'\x90' | b'\x91' | b'\x92' | b'\x93' | b'\x94' | b'\x95' | b'\x96' | b'\x97' | b'\x98' | b'\x99' | b'\x9a' | b'\x9b' | b'\x9c' | b'\x9d' | b'\x9e' | b'\x9f' | b'\xa0' | b'\xa1' | b'\xa2' | b'\xa3' | b'\xa4' | b'\xa5' | b'\xa6' | b'\xa7' | b'\xa8' | b'\xa9' | b'\xaa' | b'\xab' | b'\xac' | b'\xad' | b'\xae' | b'\xaf' | b'\xb0' | b'\xb1' | b'\xb2' | b'\xb3' | b'\xb4' | b'\xb5' | b'\xb6' | b'\xb7' | b'\xb8' | b'\xb9' | b'\xba' | b'\xbb' | b'\xbc' | b'\xbd' | b'\xbe' | b'\xbf' | b'\xc0' | b'\xc1' | b'\xc2' | b'\xc3' | b'\xc4' | b'\xc5' | b'\xc6' | b'\xc7' | b'\xc8' | b'\xc9' | b'\xca' | b'\xcb' | b'\xcc' | b'\xcd' | b'\xce' | b'\xcf' | b'\xd0' | b'\xd1' | b'\xd2' | b'\xd3' | b'\xd4' | b'\xd5' | b'\xd6' | b'\xd7' | b'\xd8' | b'\xd9' | b'\xda' | b'\xdb' | b'\xdc' | b'\xdd' | b'\xde' | b'\xdf' | b'\xe0' | b'\xe1' | b'\xe2' | b'\xe3' | b'\xe4' | b'\xe5' | b'\xe6' | b'\xe7' | b'\xe8' | b'\xe9' | b'\xea' | b'\xeb' | b'\xec' | b'\xed' | b'\xee' | b'\xef' | b'\xf0' | b'\xf1' | b'\xf2' | b'\xf3' | b'\xf4' | b'\xf5' | b'\xf6' | b'\xf7' | b'\xf8' | b'\xf9' | b'\xfa' | b'\xfb' | b'\xfc' | b'\xfd' | b'\xfe' | b'\xff'  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_opt_tx> ::= <telnet_opt> | <telnet_opt_hi>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_opt_rx> ::= r'[\x00-\xff]'  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<req_telnet_do> ::= b'\xff\xfd' <telnet_opt_tx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<req_telnet_will> ::= b'\xff\xfb' <telnet_opt_tx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_wont> ::= '\xff\xfc' <telnet_opt_rx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_dont> ::= '\xff\xfe' <telnet_opt_rx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
# RFC 854: a server may also accept the option (WILL after DO, DO after WILL)
<telnet_will_rep> ::= '\xff\xfb' <telnet_opt_rx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_do_rep> ::= '\xff\xfd' <telnet_opt_rx>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_do_answer> ::= <telnet_wont> | <telnet_will_rep>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<telnet_will_answer> ::= <telnet_dont> | <telnet_do_rep>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
# historic X-form directory commands (RFC 5797 2.5)
<req_xcup> ::= <kw_xcup> <crlf>  # RFC 5797 2.5 historic X-form commands
<req_xcwd> ::= <kw_xcwd> <sp> <target_dir_or_any> <crlf>  # RFC 5797 2.5 historic X-form commands
<req_xmkd> ::= <kw_xmkd> <sp> <target_new> <crlf>  # RFC 5797 2.5 historic X-form commands
<req_xpwd> ::= <kw_xpwd> <crlf>  # RFC 5797 2.5 historic X-form commands
<req_xrmd> ::= <kw_xrmd> <sp> <target_dir_or_any> <crlf>  # RFC 5797 2.5 historic X-form commands
# ---- RFC 2389: FEAT, OPTS
<req_feat> ::= <kw_feat> <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
# violates RFC 2389 3.1: FEAT has no parameters (501)
<req_feat_arg> ::= <kw_feat> <sp> <string> <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
<opts_utf8> ::= 'UTF8 ON' | 'UTF8 OFF'  # RFC 2389 3, 4; RFC 3659 7.9
<mlst_fact_name> ::= 'size' | 'modify' | 'create' | 'type' | 'unique' | 'perm' | 'lang' | 'media-type' | 'charset'  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 3659 7.9: OPTS SP MLST [ SP 1*( factname ";" ) ]: the SP only before at least one fact
<opts_mlst> ::= 'MLST' | 'MLST ' (<mlst_fact_name> ';')+  # RFC 2389 3, 4; RFC 3659 7.9
# violates RFC 3659 7.9: a space inside the fact list (501)
<opts_mlst_space> ::= 'MLST ' <mlst_fact_name> '; ' <mlst_fact_name> ';'  # RFC 2389 3, 4; RFC 3659 7.9
<mlst_fact_name_os> ::= 'unix.mode' | 'unix.uid' | 'unix.gid'  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 3659 7.5: OS-dependent facts (OS.token) may be selected by OPTS MLST
<opts_mlst_os> ::= 'MLST ' <mlst_fact_name_os> ';' | 'MLST type;' <mlst_fact_name_os> ';'  # RFC 2389 3, 4; RFC 3659 7.9
<opts_other> ::= r'[A-Za-z][A-Za-z0-9-]*' (' ' <string>)?  # RFC 2389 3, 4; RFC 3659 7.9
<req_opts> ::= <kw_opts> <sp> <opts_utf8> <crlf> | <kw_opts> <sp> <opts_other> <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
<opts_mlst_local> ::= 'MLST X.hidden;' | 'MLST type;x.hidden;'  # RFC 2389 3, 4; RFC 3659 7.9
<req_opts_mlst> ::= <kw_opts> <sp> <opts_mlst> <crlf> | <kw_opts> <sp> <opts_mlst_os> <crlf> | <kw_opts> <sp> <opts_mlst_local> <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
# ---- RFC 2428: EPRT, EPSV. delimiter: ASCII 33-126 (the same character four times)
<eprt_port> ::= <decimal_integer> := str(random.choice(FTP_ACTIVE_PORTS))  # RFC 2428 2, 3
<eprt_port_alt> ::= <decimal_integer> := str(random.choice(FTP_ACTIVE_PORTS_ALT))  # RFC 2428 2, 3
<eprt_v4_addr> ::= r'[0-9]{1,3}(\.[0-9]{1,3}){3}' := FTP_CLIENT_IP  # RFC 2428 2, 3
<eprt_v6_addr> ::= r'[0-9a-fA-F:]+' := '::1'  # RFC 2428 2, 3
# RFC 2428 2: <d> is any ASCII character 33-126 (the same character four times). '|' (the only delimiter vsftpd accepts) is the delimiter of the
# conforming request that leads on to the data states; every other delimiter has an alternative of its own (<eprt_v4_dXX>, <eprt_v6_dXX>) in a request
# with its own exchange (<req_eprt_v4_delim>, <req_eprt_v6_delim>: every reply). Left out (TODO below): the delimiters that occur in every valid argument ('.', ':', some digits).
<eprt_v4_pipe> ::= '|1|' <eprt_v4_addr> '|' <eprt_port> '|'  # RFC 2428 2, 3
<req_eprt_v4> ::= <kw_eprt> <sp> <eprt_v4_pipe> <crlf>  # RFC 2428 2, 3
<eprt_v6_pipe> ::= '|2|' <eprt_v6_addr> '|' <eprt_port> '|'  # RFC 2428 2, 3
<req_eprt_v6> ::= <kw_eprt> <sp> <eprt_v6_pipe> <crlf>  # RFC 2428 2, 3
<eprt_v4_d21> ::= '\x21' '1' '\x21' <eprt_v4_addr> '\x21' <eprt_port> '\x21'  # RFC 2428 2, 3
<eprt_v4_d22> ::= '\x22' '1' '\x22' <eprt_v4_addr> '\x22' <eprt_port> '\x22'  # RFC 2428 2, 3
<eprt_v4_d23> ::= '\x23' '1' '\x23' <eprt_v4_addr> '\x23' <eprt_port> '\x23'  # RFC 2428 2, 3
<eprt_v4_d24> ::= '\x24' '1' '\x24' <eprt_v4_addr> '\x24' <eprt_port> '\x24'  # RFC 2428 2, 3
<eprt_v4_d25> ::= '\x25' '1' '\x25' <eprt_v4_addr> '\x25' <eprt_port> '\x25'  # RFC 2428 2, 3
<eprt_v4_d26> ::= '\x26' '1' '\x26' <eprt_v4_addr> '\x26' <eprt_port> '\x26'  # RFC 2428 2, 3
<eprt_v4_d27> ::= '\x27' '1' '\x27' <eprt_v4_addr> '\x27' <eprt_port> '\x27'  # RFC 2428 2, 3
<eprt_v4_d28> ::= '\x28' '1' '\x28' <eprt_v4_addr> '\x28' <eprt_port> '\x28'  # RFC 2428 2, 3
<eprt_v4_d29> ::= '\x29' '1' '\x29' <eprt_v4_addr> '\x29' <eprt_port> '\x29'  # RFC 2428 2, 3
<eprt_v4_d2a> ::= '\x2a' '1' '\x2a' <eprt_v4_addr> '\x2a' <eprt_port> '\x2a'  # RFC 2428 2, 3
<eprt_v4_d2b> ::= '\x2b' '1' '\x2b' <eprt_v4_addr> '\x2b' <eprt_port> '\x2b'  # RFC 2428 2, 3
<eprt_v4_d2c> ::= '\x2c' '1' '\x2c' <eprt_v4_addr> '\x2c' <eprt_port> '\x2c'  # RFC 2428 2, 3
<eprt_v4_d2d> ::= '\x2d' '1' '\x2d' <eprt_v4_addr> '\x2d' <eprt_port> '\x2d'  # RFC 2428 2, 3
<eprt_v4_d2f> ::= '\x2f' '1' '\x2f' <eprt_v4_addr> '\x2f' <eprt_port> '\x2f'  # RFC 2428 2, 3
<eprt_v4_d35> ::= '\x35' '1' '\x35' <eprt_v4_addr> '\x35' <eprt_port> '\x35'  # RFC 2428 2, 3
<eprt_v4_d36> ::= '\x36' '1' '\x36' <eprt_v4_addr> '\x36' <eprt_port> '\x36'  # RFC 2428 2, 3
<eprt_v4_d38> ::= '\x38' '1' '\x38' <eprt_v4_addr> '\x38' <eprt_port> '\x38'  # RFC 2428 2, 3
<eprt_v4_d39> ::= '\x39' '1' '\x39' <eprt_v4_addr> '\x39' <eprt_port> '\x39'  # RFC 2428 2, 3
<eprt_v4_d3a> ::= '\x3a' '1' '\x3a' <eprt_v4_addr> '\x3a' <eprt_port> '\x3a'  # RFC 2428 2, 3
<eprt_v4_d3b> ::= '\x3b' '1' '\x3b' <eprt_v4_addr> '\x3b' <eprt_port> '\x3b'  # RFC 2428 2, 3
<eprt_v4_d3c> ::= '\x3c' '1' '\x3c' <eprt_v4_addr> '\x3c' <eprt_port> '\x3c'  # RFC 2428 2, 3
<eprt_v4_d3d> ::= '\x3d' '1' '\x3d' <eprt_v4_addr> '\x3d' <eprt_port> '\x3d'  # RFC 2428 2, 3
<eprt_v4_d3e> ::= '\x3e' '1' '\x3e' <eprt_v4_addr> '\x3e' <eprt_port> '\x3e'  # RFC 2428 2, 3
<eprt_v4_d3f> ::= '\x3f' '1' '\x3f' <eprt_v4_addr> '\x3f' <eprt_port> '\x3f'  # RFC 2428 2, 3
<eprt_v4_d40> ::= '\x40' '1' '\x40' <eprt_v4_addr> '\x40' <eprt_port> '\x40'  # RFC 2428 2, 3
<eprt_v4_d41> ::= '\x41' '1' '\x41' <eprt_v4_addr> '\x41' <eprt_port> '\x41'  # RFC 2428 2, 3
<eprt_v4_d42> ::= '\x42' '1' '\x42' <eprt_v4_addr> '\x42' <eprt_port> '\x42'  # RFC 2428 2, 3
<eprt_v4_d43> ::= '\x43' '1' '\x43' <eprt_v4_addr> '\x43' <eprt_port> '\x43'  # RFC 2428 2, 3
<eprt_v4_d44> ::= '\x44' '1' '\x44' <eprt_v4_addr> '\x44' <eprt_port> '\x44'  # RFC 2428 2, 3
<eprt_v4_d45> ::= '\x45' '1' '\x45' <eprt_v4_addr> '\x45' <eprt_port> '\x45'  # RFC 2428 2, 3
<eprt_v4_d46> ::= '\x46' '1' '\x46' <eprt_v4_addr> '\x46' <eprt_port> '\x46'  # RFC 2428 2, 3
<eprt_v4_d47> ::= '\x47' '1' '\x47' <eprt_v4_addr> '\x47' <eprt_port> '\x47'  # RFC 2428 2, 3
<eprt_v4_d48> ::= '\x48' '1' '\x48' <eprt_v4_addr> '\x48' <eprt_port> '\x48'  # RFC 2428 2, 3
<eprt_v4_d49> ::= '\x49' '1' '\x49' <eprt_v4_addr> '\x49' <eprt_port> '\x49'  # RFC 2428 2, 3
<eprt_v4_d4a> ::= '\x4a' '1' '\x4a' <eprt_v4_addr> '\x4a' <eprt_port> '\x4a'  # RFC 2428 2, 3
<eprt_v4_d4b> ::= '\x4b' '1' '\x4b' <eprt_v4_addr> '\x4b' <eprt_port> '\x4b'  # RFC 2428 2, 3
<eprt_v4_d4c> ::= '\x4c' '1' '\x4c' <eprt_v4_addr> '\x4c' <eprt_port> '\x4c'  # RFC 2428 2, 3
<eprt_v4_d4d> ::= '\x4d' '1' '\x4d' <eprt_v4_addr> '\x4d' <eprt_port> '\x4d'  # RFC 2428 2, 3
<eprt_v4_d4e> ::= '\x4e' '1' '\x4e' <eprt_v4_addr> '\x4e' <eprt_port> '\x4e'  # RFC 2428 2, 3
<eprt_v4_d4f> ::= '\x4f' '1' '\x4f' <eprt_v4_addr> '\x4f' <eprt_port> '\x4f'  # RFC 2428 2, 3
<eprt_v4_d50> ::= '\x50' '1' '\x50' <eprt_v4_addr> '\x50' <eprt_port> '\x50'  # RFC 2428 2, 3
<eprt_v4_d51> ::= '\x51' '1' '\x51' <eprt_v4_addr> '\x51' <eprt_port> '\x51'  # RFC 2428 2, 3
<eprt_v4_d52> ::= '\x52' '1' '\x52' <eprt_v4_addr> '\x52' <eprt_port> '\x52'  # RFC 2428 2, 3
<eprt_v4_d53> ::= '\x53' '1' '\x53' <eprt_v4_addr> '\x53' <eprt_port> '\x53'  # RFC 2428 2, 3
<eprt_v4_d54> ::= '\x54' '1' '\x54' <eprt_v4_addr> '\x54' <eprt_port> '\x54'  # RFC 2428 2, 3
<eprt_v4_d55> ::= '\x55' '1' '\x55' <eprt_v4_addr> '\x55' <eprt_port> '\x55'  # RFC 2428 2, 3
<eprt_v4_d56> ::= '\x56' '1' '\x56' <eprt_v4_addr> '\x56' <eprt_port> '\x56'  # RFC 2428 2, 3
<eprt_v4_d57> ::= '\x57' '1' '\x57' <eprt_v4_addr> '\x57' <eprt_port> '\x57'  # RFC 2428 2, 3
<eprt_v4_d58> ::= '\x58' '1' '\x58' <eprt_v4_addr> '\x58' <eprt_port> '\x58'  # RFC 2428 2, 3
<eprt_v4_d59> ::= '\x59' '1' '\x59' <eprt_v4_addr> '\x59' <eprt_port> '\x59'  # RFC 2428 2, 3
<eprt_v4_d5a> ::= '\x5a' '1' '\x5a' <eprt_v4_addr> '\x5a' <eprt_port> '\x5a'  # RFC 2428 2, 3
<eprt_v4_d5b> ::= '\x5b' '1' '\x5b' <eprt_v4_addr> '\x5b' <eprt_port> '\x5b'  # RFC 2428 2, 3
<eprt_v4_d5c> ::= '\x5c' '1' '\x5c' <eprt_v4_addr> '\x5c' <eprt_port> '\x5c'  # RFC 2428 2, 3
<eprt_v4_d5d> ::= '\x5d' '1' '\x5d' <eprt_v4_addr> '\x5d' <eprt_port> '\x5d'  # RFC 2428 2, 3
<eprt_v4_d5e> ::= '\x5e' '1' '\x5e' <eprt_v4_addr> '\x5e' <eprt_port> '\x5e'  # RFC 2428 2, 3
<eprt_v4_d5f> ::= '\x5f' '1' '\x5f' <eprt_v4_addr> '\x5f' <eprt_port> '\x5f'  # RFC 2428 2, 3
<eprt_v4_d60> ::= '\x60' '1' '\x60' <eprt_v4_addr> '\x60' <eprt_port> '\x60'  # RFC 2428 2, 3
<eprt_v4_d61> ::= '\x61' '1' '\x61' <eprt_v4_addr> '\x61' <eprt_port> '\x61'  # RFC 2428 2, 3
<eprt_v4_d62> ::= '\x62' '1' '\x62' <eprt_v4_addr> '\x62' <eprt_port> '\x62'  # RFC 2428 2, 3
<eprt_v4_d63> ::= '\x63' '1' '\x63' <eprt_v4_addr> '\x63' <eprt_port> '\x63'  # RFC 2428 2, 3
<eprt_v4_d64> ::= '\x64' '1' '\x64' <eprt_v4_addr> '\x64' <eprt_port> '\x64'  # RFC 2428 2, 3
<eprt_v4_d65> ::= '\x65' '1' '\x65' <eprt_v4_addr> '\x65' <eprt_port> '\x65'  # RFC 2428 2, 3
<eprt_v4_d66> ::= '\x66' '1' '\x66' <eprt_v4_addr> '\x66' <eprt_port> '\x66'  # RFC 2428 2, 3
<eprt_v4_d67> ::= '\x67' '1' '\x67' <eprt_v4_addr> '\x67' <eprt_port> '\x67'  # RFC 2428 2, 3
<eprt_v4_d68> ::= '\x68' '1' '\x68' <eprt_v4_addr> '\x68' <eprt_port> '\x68'  # RFC 2428 2, 3
<eprt_v4_d69> ::= '\x69' '1' '\x69' <eprt_v4_addr> '\x69' <eprt_port> '\x69'  # RFC 2428 2, 3
<eprt_v4_d6a> ::= '\x6a' '1' '\x6a' <eprt_v4_addr> '\x6a' <eprt_port> '\x6a'  # RFC 2428 2, 3
<eprt_v4_d6b> ::= '\x6b' '1' '\x6b' <eprt_v4_addr> '\x6b' <eprt_port> '\x6b'  # RFC 2428 2, 3
<eprt_v4_d6c> ::= '\x6c' '1' '\x6c' <eprt_v4_addr> '\x6c' <eprt_port> '\x6c'  # RFC 2428 2, 3
<eprt_v4_d6d> ::= '\x6d' '1' '\x6d' <eprt_v4_addr> '\x6d' <eprt_port> '\x6d'  # RFC 2428 2, 3
<eprt_v4_d6e> ::= '\x6e' '1' '\x6e' <eprt_v4_addr> '\x6e' <eprt_port> '\x6e'  # RFC 2428 2, 3
<eprt_v4_d6f> ::= '\x6f' '1' '\x6f' <eprt_v4_addr> '\x6f' <eprt_port> '\x6f'  # RFC 2428 2, 3
<eprt_v4_d70> ::= '\x70' '1' '\x70' <eprt_v4_addr> '\x70' <eprt_port> '\x70'  # RFC 2428 2, 3
<eprt_v4_d71> ::= '\x71' '1' '\x71' <eprt_v4_addr> '\x71' <eprt_port> '\x71'  # RFC 2428 2, 3
<eprt_v4_d72> ::= '\x72' '1' '\x72' <eprt_v4_addr> '\x72' <eprt_port> '\x72'  # RFC 2428 2, 3
<eprt_v4_d73> ::= '\x73' '1' '\x73' <eprt_v4_addr> '\x73' <eprt_port> '\x73'  # RFC 2428 2, 3
<eprt_v4_d74> ::= '\x74' '1' '\x74' <eprt_v4_addr> '\x74' <eprt_port> '\x74'  # RFC 2428 2, 3
<eprt_v4_d75> ::= '\x75' '1' '\x75' <eprt_v4_addr> '\x75' <eprt_port> '\x75'  # RFC 2428 2, 3
<eprt_v4_d76> ::= '\x76' '1' '\x76' <eprt_v4_addr> '\x76' <eprt_port> '\x76'  # RFC 2428 2, 3
<eprt_v4_d77> ::= '\x77' '1' '\x77' <eprt_v4_addr> '\x77' <eprt_port> '\x77'  # RFC 2428 2, 3
<eprt_v4_d78> ::= '\x78' '1' '\x78' <eprt_v4_addr> '\x78' <eprt_port> '\x78'  # RFC 2428 2, 3
<eprt_v4_d79> ::= '\x79' '1' '\x79' <eprt_v4_addr> '\x79' <eprt_port> '\x79'  # RFC 2428 2, 3
<eprt_v4_d7a> ::= '\x7a' '1' '\x7a' <eprt_v4_addr> '\x7a' <eprt_port> '\x7a'  # RFC 2428 2, 3
<eprt_v4_d7b> ::= '\x7b' '1' '\x7b' <eprt_v4_addr> '\x7b' <eprt_port> '\x7b'  # RFC 2428 2, 3
<eprt_v4_d7d> ::= '\x7d' '1' '\x7d' <eprt_v4_addr> '\x7d' <eprt_port> '\x7d'  # RFC 2428 2, 3
<eprt_v4_d7e> ::= '\x7e' '1' '\x7e' <eprt_v4_addr> '\x7e' <eprt_port> '\x7e'  # RFC 2428 2, 3
<eprt_v4_d33> ::= '\x33' '1' '\x33' <eprt_v4_addr> '\x33' <eprt_port_alt> '\x33'  # RFC 2428 2, 3
<eprt_v4_d34> ::= '\x34' '1' '\x34' <eprt_v4_addr> '\x34' <eprt_port_alt> '\x34'  # RFC 2428 2, 3
<req_eprt_v4_delim> ::= <kw_eprt> <sp> ( <eprt_v4_d21> | <eprt_v4_d22> | <eprt_v4_d23> | <eprt_v4_d24> | <eprt_v4_d25> | <eprt_v4_d26> | <eprt_v4_d27> | <eprt_v4_d28> | <eprt_v4_d29> | <eprt_v4_d2a> | <eprt_v4_d2b> | <eprt_v4_d2c> | <eprt_v4_d2d> | <eprt_v4_d2f> | <eprt_v4_d35> | <eprt_v4_d36> | <eprt_v4_d38> | <eprt_v4_d39> | <eprt_v4_d3a> | <eprt_v4_d3b> | <eprt_v4_d3c> | <eprt_v4_d3d> | <eprt_v4_d3e> | <eprt_v4_d3f> | <eprt_v4_d40> | <eprt_v4_d41> | <eprt_v4_d42> | <eprt_v4_d43> | <eprt_v4_d44> | <eprt_v4_d45> | <eprt_v4_d46> | <eprt_v4_d47> | <eprt_v4_d48> | <eprt_v4_d49> | <eprt_v4_d4a> | <eprt_v4_d4b> | <eprt_v4_d4c> | <eprt_v4_d4d> | <eprt_v4_d4e> | <eprt_v4_d4f> | <eprt_v4_d50> | <eprt_v4_d51> | <eprt_v4_d52> | <eprt_v4_d53> | <eprt_v4_d54> | <eprt_v4_d55> | <eprt_v4_d56> | <eprt_v4_d57> | <eprt_v4_d58> | <eprt_v4_d59> | <eprt_v4_d5a> | <eprt_v4_d5b> | <eprt_v4_d5c> | <eprt_v4_d5d> | <eprt_v4_d5e> | <eprt_v4_d5f> | <eprt_v4_d60> | <eprt_v4_d61> | <eprt_v4_d62> | <eprt_v4_d63> | <eprt_v4_d64> | <eprt_v4_d65> | <eprt_v4_d66> | <eprt_v4_d67> | <eprt_v4_d68> | <eprt_v4_d69> | <eprt_v4_d6a> | <eprt_v4_d6b> | <eprt_v4_d6c> | <eprt_v4_d6d> | <eprt_v4_d6e> | <eprt_v4_d6f> | <eprt_v4_d70> | <eprt_v4_d71> | <eprt_v4_d72> | <eprt_v4_d73> | <eprt_v4_d74> | <eprt_v4_d75> | <eprt_v4_d76> | <eprt_v4_d77> | <eprt_v4_d78> | <eprt_v4_d79> | <eprt_v4_d7a> | <eprt_v4_d7b> | <eprt_v4_d7d> | <eprt_v4_d7e> | <eprt_v4_d33> | <eprt_v4_d34> ) <crlf>  # RFC 2428 2, 3
<eprt_v6_d21> ::= '\x21' '2' '\x21' <eprt_v6_addr> '\x21' <eprt_port> '\x21'  # RFC 2428 2, 3
<eprt_v6_d22> ::= '\x22' '2' '\x22' <eprt_v6_addr> '\x22' <eprt_port> '\x22'  # RFC 2428 2, 3
<eprt_v6_d23> ::= '\x23' '2' '\x23' <eprt_v6_addr> '\x23' <eprt_port> '\x23'  # RFC 2428 2, 3
<eprt_v6_d24> ::= '\x24' '2' '\x24' <eprt_v6_addr> '\x24' <eprt_port> '\x24'  # RFC 2428 2, 3
<eprt_v6_d25> ::= '\x25' '2' '\x25' <eprt_v6_addr> '\x25' <eprt_port> '\x25'  # RFC 2428 2, 3
<eprt_v6_d26> ::= '\x26' '2' '\x26' <eprt_v6_addr> '\x26' <eprt_port> '\x26'  # RFC 2428 2, 3
<eprt_v6_d27> ::= '\x27' '2' '\x27' <eprt_v6_addr> '\x27' <eprt_port> '\x27'  # RFC 2428 2, 3
<eprt_v6_d28> ::= '\x28' '2' '\x28' <eprt_v6_addr> '\x28' <eprt_port> '\x28'  # RFC 2428 2, 3
<eprt_v6_d29> ::= '\x29' '2' '\x29' <eprt_v6_addr> '\x29' <eprt_port> '\x29'  # RFC 2428 2, 3
<eprt_v6_d2a> ::= '\x2a' '2' '\x2a' <eprt_v6_addr> '\x2a' <eprt_port> '\x2a'  # RFC 2428 2, 3
<eprt_v6_d2b> ::= '\x2b' '2' '\x2b' <eprt_v6_addr> '\x2b' <eprt_port> '\x2b'  # RFC 2428 2, 3
<eprt_v6_d2c> ::= '\x2c' '2' '\x2c' <eprt_v6_addr> '\x2c' <eprt_port> '\x2c'  # RFC 2428 2, 3
<eprt_v6_d2d> ::= '\x2d' '2' '\x2d' <eprt_v6_addr> '\x2d' <eprt_port> '\x2d'  # RFC 2428 2, 3
<eprt_v6_d2e> ::= '\x2e' '2' '\x2e' <eprt_v6_addr> '\x2e' <eprt_port> '\x2e'  # RFC 2428 2, 3
<eprt_v6_d2f> ::= '\x2f' '2' '\x2f' <eprt_v6_addr> '\x2f' <eprt_port> '\x2f'  # RFC 2428 2, 3
<eprt_v6_d35> ::= '\x35' '2' '\x35' <eprt_v6_addr> '\x35' <eprt_port> '\x35'  # RFC 2428 2, 3
<eprt_v6_d36> ::= '\x36' '2' '\x36' <eprt_v6_addr> '\x36' <eprt_port> '\x36'  # RFC 2428 2, 3
<eprt_v6_d37> ::= '\x37' '2' '\x37' <eprt_v6_addr> '\x37' <eprt_port> '\x37'  # RFC 2428 2, 3
<eprt_v6_d38> ::= '\x38' '2' '\x38' <eprt_v6_addr> '\x38' <eprt_port> '\x38'  # RFC 2428 2, 3
<eprt_v6_d39> ::= '\x39' '2' '\x39' <eprt_v6_addr> '\x39' <eprt_port> '\x39'  # RFC 2428 2, 3
<eprt_v6_d3b> ::= '\x3b' '2' '\x3b' <eprt_v6_addr> '\x3b' <eprt_port> '\x3b'  # RFC 2428 2, 3
<eprt_v6_d3c> ::= '\x3c' '2' '\x3c' <eprt_v6_addr> '\x3c' <eprt_port> '\x3c'  # RFC 2428 2, 3
<eprt_v6_d3d> ::= '\x3d' '2' '\x3d' <eprt_v6_addr> '\x3d' <eprt_port> '\x3d'  # RFC 2428 2, 3
<eprt_v6_d3e> ::= '\x3e' '2' '\x3e' <eprt_v6_addr> '\x3e' <eprt_port> '\x3e'  # RFC 2428 2, 3
<eprt_v6_d3f> ::= '\x3f' '2' '\x3f' <eprt_v6_addr> '\x3f' <eprt_port> '\x3f'  # RFC 2428 2, 3
<eprt_v6_d40> ::= '\x40' '2' '\x40' <eprt_v6_addr> '\x40' <eprt_port> '\x40'  # RFC 2428 2, 3
<eprt_v6_d41> ::= '\x41' '2' '\x41' <eprt_v6_addr> '\x41' <eprt_port> '\x41'  # RFC 2428 2, 3
<eprt_v6_d42> ::= '\x42' '2' '\x42' <eprt_v6_addr> '\x42' <eprt_port> '\x42'  # RFC 2428 2, 3
<eprt_v6_d43> ::= '\x43' '2' '\x43' <eprt_v6_addr> '\x43' <eprt_port> '\x43'  # RFC 2428 2, 3
<eprt_v6_d44> ::= '\x44' '2' '\x44' <eprt_v6_addr> '\x44' <eprt_port> '\x44'  # RFC 2428 2, 3
<eprt_v6_d45> ::= '\x45' '2' '\x45' <eprt_v6_addr> '\x45' <eprt_port> '\x45'  # RFC 2428 2, 3
<eprt_v6_d46> ::= '\x46' '2' '\x46' <eprt_v6_addr> '\x46' <eprt_port> '\x46'  # RFC 2428 2, 3
<eprt_v6_d47> ::= '\x47' '2' '\x47' <eprt_v6_addr> '\x47' <eprt_port> '\x47'  # RFC 2428 2, 3
<eprt_v6_d48> ::= '\x48' '2' '\x48' <eprt_v6_addr> '\x48' <eprt_port> '\x48'  # RFC 2428 2, 3
<eprt_v6_d49> ::= '\x49' '2' '\x49' <eprt_v6_addr> '\x49' <eprt_port> '\x49'  # RFC 2428 2, 3
<eprt_v6_d4a> ::= '\x4a' '2' '\x4a' <eprt_v6_addr> '\x4a' <eprt_port> '\x4a'  # RFC 2428 2, 3
<eprt_v6_d4b> ::= '\x4b' '2' '\x4b' <eprt_v6_addr> '\x4b' <eprt_port> '\x4b'  # RFC 2428 2, 3
<eprt_v6_d4c> ::= '\x4c' '2' '\x4c' <eprt_v6_addr> '\x4c' <eprt_port> '\x4c'  # RFC 2428 2, 3
<eprt_v6_d4d> ::= '\x4d' '2' '\x4d' <eprt_v6_addr> '\x4d' <eprt_port> '\x4d'  # RFC 2428 2, 3
<eprt_v6_d4e> ::= '\x4e' '2' '\x4e' <eprt_v6_addr> '\x4e' <eprt_port> '\x4e'  # RFC 2428 2, 3
<eprt_v6_d4f> ::= '\x4f' '2' '\x4f' <eprt_v6_addr> '\x4f' <eprt_port> '\x4f'  # RFC 2428 2, 3
<eprt_v6_d50> ::= '\x50' '2' '\x50' <eprt_v6_addr> '\x50' <eprt_port> '\x50'  # RFC 2428 2, 3
<eprt_v6_d51> ::= '\x51' '2' '\x51' <eprt_v6_addr> '\x51' <eprt_port> '\x51'  # RFC 2428 2, 3
<eprt_v6_d52> ::= '\x52' '2' '\x52' <eprt_v6_addr> '\x52' <eprt_port> '\x52'  # RFC 2428 2, 3
<eprt_v6_d53> ::= '\x53' '2' '\x53' <eprt_v6_addr> '\x53' <eprt_port> '\x53'  # RFC 2428 2, 3
<eprt_v6_d54> ::= '\x54' '2' '\x54' <eprt_v6_addr> '\x54' <eprt_port> '\x54'  # RFC 2428 2, 3
<eprt_v6_d55> ::= '\x55' '2' '\x55' <eprt_v6_addr> '\x55' <eprt_port> '\x55'  # RFC 2428 2, 3
<eprt_v6_d56> ::= '\x56' '2' '\x56' <eprt_v6_addr> '\x56' <eprt_port> '\x56'  # RFC 2428 2, 3
<eprt_v6_d57> ::= '\x57' '2' '\x57' <eprt_v6_addr> '\x57' <eprt_port> '\x57'  # RFC 2428 2, 3
<eprt_v6_d58> ::= '\x58' '2' '\x58' <eprt_v6_addr> '\x58' <eprt_port> '\x58'  # RFC 2428 2, 3
<eprt_v6_d59> ::= '\x59' '2' '\x59' <eprt_v6_addr> '\x59' <eprt_port> '\x59'  # RFC 2428 2, 3
<eprt_v6_d5a> ::= '\x5a' '2' '\x5a' <eprt_v6_addr> '\x5a' <eprt_port> '\x5a'  # RFC 2428 2, 3
<eprt_v6_d5b> ::= '\x5b' '2' '\x5b' <eprt_v6_addr> '\x5b' <eprt_port> '\x5b'  # RFC 2428 2, 3
<eprt_v6_d5c> ::= '\x5c' '2' '\x5c' <eprt_v6_addr> '\x5c' <eprt_port> '\x5c'  # RFC 2428 2, 3
<eprt_v6_d5d> ::= '\x5d' '2' '\x5d' <eprt_v6_addr> '\x5d' <eprt_port> '\x5d'  # RFC 2428 2, 3
<eprt_v6_d5e> ::= '\x5e' '2' '\x5e' <eprt_v6_addr> '\x5e' <eprt_port> '\x5e'  # RFC 2428 2, 3
<eprt_v6_d5f> ::= '\x5f' '2' '\x5f' <eprt_v6_addr> '\x5f' <eprt_port> '\x5f'  # RFC 2428 2, 3
<eprt_v6_d60> ::= '\x60' '2' '\x60' <eprt_v6_addr> '\x60' <eprt_port> '\x60'  # RFC 2428 2, 3
<eprt_v6_d61> ::= '\x61' '2' '\x61' <eprt_v6_addr> '\x61' <eprt_port> '\x61'  # RFC 2428 2, 3
<eprt_v6_d62> ::= '\x62' '2' '\x62' <eprt_v6_addr> '\x62' <eprt_port> '\x62'  # RFC 2428 2, 3
<eprt_v6_d63> ::= '\x63' '2' '\x63' <eprt_v6_addr> '\x63' <eprt_port> '\x63'  # RFC 2428 2, 3
<eprt_v6_d64> ::= '\x64' '2' '\x64' <eprt_v6_addr> '\x64' <eprt_port> '\x64'  # RFC 2428 2, 3
<eprt_v6_d65> ::= '\x65' '2' '\x65' <eprt_v6_addr> '\x65' <eprt_port> '\x65'  # RFC 2428 2, 3
<eprt_v6_d66> ::= '\x66' '2' '\x66' <eprt_v6_addr> '\x66' <eprt_port> '\x66'  # RFC 2428 2, 3
<eprt_v6_d67> ::= '\x67' '2' '\x67' <eprt_v6_addr> '\x67' <eprt_port> '\x67'  # RFC 2428 2, 3
<eprt_v6_d68> ::= '\x68' '2' '\x68' <eprt_v6_addr> '\x68' <eprt_port> '\x68'  # RFC 2428 2, 3
<eprt_v6_d69> ::= '\x69' '2' '\x69' <eprt_v6_addr> '\x69' <eprt_port> '\x69'  # RFC 2428 2, 3
<eprt_v6_d6a> ::= '\x6a' '2' '\x6a' <eprt_v6_addr> '\x6a' <eprt_port> '\x6a'  # RFC 2428 2, 3
<eprt_v6_d6b> ::= '\x6b' '2' '\x6b' <eprt_v6_addr> '\x6b' <eprt_port> '\x6b'  # RFC 2428 2, 3
<eprt_v6_d6c> ::= '\x6c' '2' '\x6c' <eprt_v6_addr> '\x6c' <eprt_port> '\x6c'  # RFC 2428 2, 3
<eprt_v6_d6d> ::= '\x6d' '2' '\x6d' <eprt_v6_addr> '\x6d' <eprt_port> '\x6d'  # RFC 2428 2, 3
<eprt_v6_d6e> ::= '\x6e' '2' '\x6e' <eprt_v6_addr> '\x6e' <eprt_port> '\x6e'  # RFC 2428 2, 3
<eprt_v6_d6f> ::= '\x6f' '2' '\x6f' <eprt_v6_addr> '\x6f' <eprt_port> '\x6f'  # RFC 2428 2, 3
<eprt_v6_d70> ::= '\x70' '2' '\x70' <eprt_v6_addr> '\x70' <eprt_port> '\x70'  # RFC 2428 2, 3
<eprt_v6_d71> ::= '\x71' '2' '\x71' <eprt_v6_addr> '\x71' <eprt_port> '\x71'  # RFC 2428 2, 3
<eprt_v6_d72> ::= '\x72' '2' '\x72' <eprt_v6_addr> '\x72' <eprt_port> '\x72'  # RFC 2428 2, 3
<eprt_v6_d73> ::= '\x73' '2' '\x73' <eprt_v6_addr> '\x73' <eprt_port> '\x73'  # RFC 2428 2, 3
<eprt_v6_d74> ::= '\x74' '2' '\x74' <eprt_v6_addr> '\x74' <eprt_port> '\x74'  # RFC 2428 2, 3
<eprt_v6_d75> ::= '\x75' '2' '\x75' <eprt_v6_addr> '\x75' <eprt_port> '\x75'  # RFC 2428 2, 3
<eprt_v6_d76> ::= '\x76' '2' '\x76' <eprt_v6_addr> '\x76' <eprt_port> '\x76'  # RFC 2428 2, 3
<eprt_v6_d77> ::= '\x77' '2' '\x77' <eprt_v6_addr> '\x77' <eprt_port> '\x77'  # RFC 2428 2, 3
<eprt_v6_d78> ::= '\x78' '2' '\x78' <eprt_v6_addr> '\x78' <eprt_port> '\x78'  # RFC 2428 2, 3
<eprt_v6_d79> ::= '\x79' '2' '\x79' <eprt_v6_addr> '\x79' <eprt_port> '\x79'  # RFC 2428 2, 3
<eprt_v6_d7a> ::= '\x7a' '2' '\x7a' <eprt_v6_addr> '\x7a' <eprt_port> '\x7a'  # RFC 2428 2, 3
<eprt_v6_d7b> ::= '\x7b' '2' '\x7b' <eprt_v6_addr> '\x7b' <eprt_port> '\x7b'  # RFC 2428 2, 3
<eprt_v6_d7d> ::= '\x7d' '2' '\x7d' <eprt_v6_addr> '\x7d' <eprt_port> '\x7d'  # RFC 2428 2, 3
<eprt_v6_d7e> ::= '\x7e' '2' '\x7e' <eprt_v6_addr> '\x7e' <eprt_port> '\x7e'  # RFC 2428 2, 3
<eprt_v6_d30> ::= '\x30' '2' '\x30' <eprt_v6_addr> '\x30' <eprt_port_alt> '\x30'  # RFC 2428 2, 3
<eprt_v6_d33> ::= '\x33' '2' '\x33' <eprt_v6_addr> '\x33' <eprt_port_alt> '\x33'  # RFC 2428 2, 3
<eprt_v6_d34> ::= '\x34' '2' '\x34' <eprt_v6_addr> '\x34' <eprt_port_alt> '\x34'  # RFC 2428 2, 3
<req_eprt_v6_delim> ::= <kw_eprt> <sp> ( <eprt_v6_d21> | <eprt_v6_d22> | <eprt_v6_d23> | <eprt_v6_d24> | <eprt_v6_d25> | <eprt_v6_d26> | <eprt_v6_d27> | <eprt_v6_d28> | <eprt_v6_d29> | <eprt_v6_d2a> | <eprt_v6_d2b> | <eprt_v6_d2c> | <eprt_v6_d2d> | <eprt_v6_d2e> | <eprt_v6_d2f> | <eprt_v6_d35> | <eprt_v6_d36> | <eprt_v6_d37> | <eprt_v6_d38> | <eprt_v6_d39> | <eprt_v6_d3b> | <eprt_v6_d3c> | <eprt_v6_d3d> | <eprt_v6_d3e> | <eprt_v6_d3f> | <eprt_v6_d40> | <eprt_v6_d41> | <eprt_v6_d42> | <eprt_v6_d43> | <eprt_v6_d44> | <eprt_v6_d45> | <eprt_v6_d46> | <eprt_v6_d47> | <eprt_v6_d48> | <eprt_v6_d49> | <eprt_v6_d4a> | <eprt_v6_d4b> | <eprt_v6_d4c> | <eprt_v6_d4d> | <eprt_v6_d4e> | <eprt_v6_d4f> | <eprt_v6_d50> | <eprt_v6_d51> | <eprt_v6_d52> | <eprt_v6_d53> | <eprt_v6_d54> | <eprt_v6_d55> | <eprt_v6_d56> | <eprt_v6_d57> | <eprt_v6_d58> | <eprt_v6_d59> | <eprt_v6_d5a> | <eprt_v6_d5b> | <eprt_v6_d5c> | <eprt_v6_d5d> | <eprt_v6_d5e> | <eprt_v6_d5f> | <eprt_v6_d60> | <eprt_v6_d61> | <eprt_v6_d62> | <eprt_v6_d63> | <eprt_v6_d64> | <eprt_v6_d65> | <eprt_v6_d66> | <eprt_v6_d67> | <eprt_v6_d68> | <eprt_v6_d69> | <eprt_v6_d6a> | <eprt_v6_d6b> | <eprt_v6_d6c> | <eprt_v6_d6d> | <eprt_v6_d6e> | <eprt_v6_d6f> | <eprt_v6_d70> | <eprt_v6_d71> | <eprt_v6_d72> | <eprt_v6_d73> | <eprt_v6_d74> | <eprt_v6_d75> | <eprt_v6_d76> | <eprt_v6_d77> | <eprt_v6_d78> | <eprt_v6_d79> | <eprt_v6_d7a> | <eprt_v6_d7b> | <eprt_v6_d7d> | <eprt_v6_d7e> | <eprt_v6_d30> | <eprt_v6_d33> | <eprt_v6_d34> ) <crlf>  # RFC 2428 2, 3

# violates RFC 2428 2: unknown network protocol number gets 522
<req_eprt_unsupported_af> ::= <kw_eprt> <sp> '|9|' <eprt_v4_addr> '|' <eprt_port> '|' <crlf>  # RFC 2428 2, 3
# violates RFC 2428 2: EPRT carries protocol, address and port (here the port is missing)
<req_eprt_incomplete> ::= <kw_eprt> <sp> '|1|' <eprt_v4_addr> '|' <crlf>  # RFC 2428 2, 3
# violate RFC 2428 2: one SP after EPRT; delimiter in ASCII 33-126; net-prt an IANA number; address format of the protocol
<req_eprt_nospace> ::= <kw_eprt> <eprt_v4_pipe> <crlf>  # RFC 2428 2, 3
<req_eprt_bad_delim> ::= <kw_eprt> <sp> ' 1 ' <eprt_v4_addr> ' ' <eprt_port> ' ' <crlf>  # RFC 2428 2, 3
<req_eprt_bad_af> ::= <kw_eprt> <sp> '|' r'[a-z][a-z0-9]*' '|' <eprt_v4_addr> '|' <eprt_port> '|' <crlf>  # RFC 2428 2, 3
<req_eprt_addr_mismatch> ::= <kw_eprt> <sp> '|1|' <eprt_v6_addr> '|' <eprt_port> '|' <crlf> | <kw_eprt> <sp> '|2|' <eprt_v4_addr> '|' <eprt_port> '|' <crlf>  # RFC 2428 2, 3
<req_eprt_malformed> ::= <req_eprt_nospace> | <req_eprt_bad_delim> | <req_eprt_bad_af> | <req_eprt_addr_mismatch>  # RFC 2428 2, 3
<net_prt_1> ::= '1'  # RFC 2428 2, 3
<net_prt_2> ::= '2'  # RFC 2428 2, 3
<req_epsv> ::= <kw_epsv> <crlf> | <kw_epsv> <sp> <net_prt_1> <crlf> | <kw_epsv> <sp> <net_prt_2> <crlf>  # RFC 2428 2, 3
<req_epsv_all> ::= <kw_epsv> <sp> <epsv_all_kw> <crlf>  # RFC 2428 2, 3
<epsv_all_kw> ::= 'ALL' | 'all'  # RFC 2428 2, 3
# violates RFC 2428 3: EPSV with an unsupported network protocol must get 522
<req_epsv_unsupported> ::= <kw_epsv> <sp> '9' <crlf>  # RFC 2428 2, 3
# ---- RFC 3659: MDTM SIZE MLST MLSD (REST in STREAM mode above)
<req_mdtm> ::= <kw_mdtm> <sp> <target_any> <crlf>  # RFC 3659 3, 4, 7
<req_size> ::= <kw_size> <sp> <target_any> <crlf>  # RFC 3659 3, 4, 7
<req_mlst> ::= <kw_mlst> <crlf> | <kw_mlst> <sp> <target_any> <crlf>  # RFC 3659 3, 4, 7
<req_mlsd> ::= <kw_mlsd> <crlf> | <kw_mlsd> <sp> <target_any> <crlf>  # RFC 3659 3, 4, 7
# ---- RFC 2640: LANG [SP lang-tag] (RFC 1766 tag)
<lang_tag> ::= r'[A-Za-z]{1,8}(-[A-Za-z]{1,8})*'  # RFC 2640 4
<req_lang> ::= <kw_lang> <crlf> | <kw_lang> <sp> <lang_tag> <crlf>  # RFC 2640 4
# RFC 2640 4.1, 4.3: a tag taken from the LANG line of FEAT (the shared tag rule, set by a where equality to the advertised tag)
<lang_tag_adv> ::= <lang_tag>  # RFC 2640 4
where forall <t> in <lang_tag_adv>: str(<t>) == last_feat_lang_tag(<t>)
<req_lang_feat> ::= <kw_lang> <sp> <lang_tag_adv> <crlf>  # RFC 2640 4
# violates RFC 2640 4.1: the LANG parameter is a language tag
<req_lang_bad_tag> ::= <kw_lang> <sp> <pr_string> '/' <crlf>  # RFC 2640 4
# ---- RFC 2228 / 4217: AUTH ADAT PBSZ PROT CCC MIC CONF ENC
<auth_tls> ::= 'TLS' | 'tls'  # RFC 2228 3, 5; RFC 4217
<auth_ssl> ::= 'SSL' | 'ssl' | 'TLS-P'  # RFC 2228 3, 5; RFC 4217
<auth_gssapi> ::= 'GSSAPI' | 'gssapi'  # RFC 2228 3, 5; RFC 4217
<auth_krb4> ::= 'KERBEROS_V4' | 'kerberos_v4'  # RFC 2228 3, 5; RFC 4217
<auth_private> ::= 'X-' r'[A-Za-z0-9_-]+'  # RFC 2228 3, 5; RFC 4217
<req_auth_tls> ::= <kw_auth> <sp> <auth_tls> <crlf>  # RFC 2228 3, 5; RFC 4217
# violates RFC 4217 17: the client MUST use 'TLS' ('TLS-C' is a synonym servers SHOULD accept)
<auth_tls_c> ::= 'TLS-C'  # RFC 2228 3, 5; RFC 4217
<req_auth_tls_c> ::= <kw_auth> <sp> <auth_tls_c> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_auth_other> ::= <kw_auth> <sp> <auth_ssl> <crlf> | <kw_auth> <sp> <auth_private> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_auth_krb4> ::= <kw_auth> <sp> <auth_krb4> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_auth_gssapi> ::= <kw_auth> <sp> <auth_gssapi> <crlf>  # RFC 2228 3, 5; RFC 4217
# violates RFC 2228 3: mechanism names are registered or start with X-
<req_auth_unregistered> ::= <kw_auth> <sp> r'[0-9][A-Za-z0-9]*' <crlf>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 9: base 64 (never empty: at least one quantum); the same rule for sent arguments and received 63z text
<base64_data> ::= r'([A-Za-z0-9+/]{4})+([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?|([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)' := base64.b64encode(os.urandom(random.randint(1, 12))).decode()  # RFC 2228 3, 5; RFC 4217
# violate RFC 2228 8.1 / 9: the ADAT/MIC/CONF/ENC argument is base 64 (here characters outside the alphabet; 501 is the reply the spec names)
<base64_bad> ::= r'[A-Za-z0-9+/]*[!@#$%^&*(){}<>?;:,.][A-Za-z0-9+/]*'
<req_adat_invalid> ::= <kw_adat> <sp> <base64_bad> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_mic_invalid> ::= <kw_mic> <sp> <base64_bad> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_conf_invalid> ::= <kw_conf> <sp> <base64_bad> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_enc_invalid> ::= <kw_enc> <sp> <base64_bad> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_base64_invalid> ::= <req_adat_invalid> | <req_mic_invalid> | <req_conf_invalid> | <req_enc_invalid>  # RFC 959 5.4
<req_adat> ::= <kw_adat> <sp> <base64_data> <crlf>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PBSZ: a decimal integer from 0 (RFC 4217 8) up to 2^32-1
<pbsz_decimal> ::= r'[1-9][0-9]{0,8}'  # RFC 2228 3, 5; RFC 4217
<pbsz_large> ::= r'[1-3][0-9]{9}|4[01][0-9]{8}|42[0-8][0-9]{7}|429[0-3][0-9]{6}|4294[0-8][0-9]{5}|42949[0-5][0-9]{4}|429496[0-6][0-9]{3}|4294967[01][0-9]{2}|42949672[0-8][0-9]|429496729[0-5]'  # RFC 2228 3, 5; RFC 4217
<req_pbsz> ::= <kw_pbsz> <sp> <pbsz_zero> <crlf> | <kw_pbsz> <sp> <pbsz_decimal> <crlf> | <kw_pbsz> <sp> <pbsz_large> <crlf>  # RFC 2228 3, 5; RFC 4217
<pbsz_zero> ::= '0'  # RFC 2228 3, 5; RFC 4217
# violates RFC 2228 3 PBSZ: the argument is a decimal integer fitting 32 bits
<req_pbsz_overflow> ::= <kw_pbsz> <sp> r'[5-9][0-9]{9}|[1-9][0-9]{10,12}|4[3-9][0-9]{8}|429[5-9][0-9]{6}|42949[89][0-9]{4}|429497[0-9]{4}|4294967(29[6-9]|[3-9][0-9]{2})' <crlf>  # RFC 2228 3, 5; RFC 4217
# violates RFC 2228 3 PBSZ: the argument is a decimal integer (not a word, a sign, a fraction)
<req_pbsz_nondecimal> ::= <kw_pbsz> <sp> <non_numeric> <crlf>  # RFC 2228 3, 5; RFC 4217
<prot_c> ::= 'C' | 'c'  # RFC 2228 3, 5; RFC 4217
<prot_s> ::= 'S' | 's'  # RFC 2228 3, 5; RFC 4217
<prot_e> ::= 'E' | 'e'  # RFC 2228 3, 5; RFC 4217
<prot_p> ::= 'P' | 'p'  # RFC 2228 3, 5; RFC 4217
<prot_protected_level> ::= <prot_s> | <prot_e> | <prot_p>  # RFC 2228 3, 5; RFC 4217
<prot_level> ::= <prot_c> | <prot_protected_level>  # RFC 2228 3, 5; RFC 4217
# PROT C keeps the clear data channel; an accepted S, E or P switches the data channel to protected, encapsulated mode (RFC 2228 6: another layer, TODO)
<req_prot> ::= <kw_prot> <sp> <prot_c> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_prot_protected> ::= <kw_prot> <sp> <prot_protected_level> <crlf>  # RFC 2228 3, 5; RFC 4217
# violates RFC 2228 8.1: <prot-code> ::= C | S | E | P (any other code gets 504; no code 501)
<req_prot_invalid> ::= <kw_prot> <sp> r'[ABDF-OQRT-Zabdf-oqrt-z]' <crlf> | <kw_prot> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_ccc> ::= <kw_ccc> <crlf>  # RFC 2228 3, 5; RFC 4217
# violates RFC 2228 3: CCC takes no argument
<req_ccc_arg> ::= <kw_ccc> <sp> <string> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_mic> ::= <kw_mic> <sp> <base64_data> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_conf> ::= <kw_conf> <sp> <base64_data> <crlf>  # RFC 2228 3, 5; RFC 4217
<req_enc> ::= <kw_enc> <sp> <base64_data> <crlf>  # RFC 2228 3, 5; RFC 4217

# ============================== EXCHANGES: one nonterminal per request and reply class selecting the next state ==========
# ============================== TRANSFERS (RFC 959 3.2, 3.3, 4.1.3, 5.4) =====================================
# After a 1yz reply the data connection carries the data; the server closes it (download) or the client does (upload);
# the completion reply and the data/closure event arrive in either order (RFC 959 3.2, 5.2).
<xfer_marker> ::= <Server:r110>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_retr> ::= <xfer_markers> <ServerData:ClientData:data_file>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_file>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_list> ::= <ServerData:ClientData:data_list>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_list>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_nlst> ::= <ServerData:ClientData:data_nlst>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_nlst>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_mlsd> ::= <ServerData:ClientData:data_mlsd>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_mlsd>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up> ::= <xfer_markers> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_markers> ::= <xfer_marker>*  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_close_srv> ::= <SocketControlServer:close_data>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<close_data> ::= 'Data socket closed.\r\n'  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_final_ok> ::= <r226> | <r250>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_final_fail> ::= <r425> | <r426> | <r451>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_final_stor> ::= <r226> | <r250> | <r425> | <r426> | <r451> | <r551> | <r552>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_start_down> ::= <r125> | <r150>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_start_stou> ::= <r125_stou> | <r150_stou>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# RFC 959 3.3 / RFC 1123: the spec sets no time limit for the completion reply; a server whose data connection never comes (no connection
# prepared, or one it does not use) may keep waiting for it: every transfer exchange is guarded by a timer (started before the request, cancelled by
# the completion); its expiry ends the session (the client gives up: RFC 959 5.4 names no reply for it). The timer is shorter than the driver's
# response timeout (sut.json) which would otherwise end the wait first.
<nd_timer_start> ::= <timer_start>  # RFC 959 5.4
<nd_timer_cancel> ::= <timer_cancel>  # RFC 959 5.4
<nd_timer_expired> ::= <timer_expired>  # RFC 959 5.4
where all(str(<t>..<timer_timeout>) == '10' for <t> in *<nd_timer_start>)
where all(str(<t>..<timer_id>) == '1' for <t> in *<nd_timer_start>)
where all(str(<t>..<timer_id>) == '1' for <t> in *<nd_timer_cancel>)
where all(str(<t>..<timer_id>) == '1' for <t> in *<nd_timer_expired>)
# RFC 959 3.3: a transfer command without PORT/PASV uses the default data port; refused with 425 or an error
# ---- data formats: block (RFC 959 3.4.2), compressed (3.4.3), record structure in stream mode (3.1.2.2, 3.4.1), page structure (3.1.2.3, Appendix I)
<blk_byte> ::= r'[\x00-\xff]'  # RFC 959 5.4
# block header (RFC 959 3.4.2): 8-bit descriptor (128 EOR, 64 EOF, 32 suspect, 16 restart marker) and a 16-bit byte count
<blk_count> ::= r'[\x00-\xff]{2}' := small_count()  # RFC 959 5.4
# the descriptor bits combine freely (RFC 959 3.4.2: "as many bits as necessary may be flagged"); the restart marker bit (16) makes the data a marker
<blk_desc_data> ::= '\x00' | '\x80' | '\x20' | '\xa0'  # RFC 959 5.4
<blk_desc_marker> ::= '\x10' | '\x90' | '\x30' | '\xb0'  # RFC 959 5.4
<blk_desc_marker_eof> ::= '\x50' | '\xd0' | '\x70' | '\xf0'  # RFC 959 5.4
<blk_desc_eof> ::= '\x40' | '\xc0' | '\x60' | '\xe0'  # RFC 959 5.4
<blk_data> ::= <blk_byte>{blk_len(<blk_count>)}  # RFC 959 5.4
<blk_block> ::= <blk_desc_data> <blk_count> <blk_data>  # RFC 959 5.4
# RFC 959 3.4.2 / 3.5: the restart marker block carries printable characters without space (C12, C13)
<blk_marker_data> ::= <pr_char>{blk_len(<blk_count>)}  # RFC 959 5.4
<pr_char> ::= r'[\x21-\x7e]'  # RFC 959 5.4
<blk_marker_block> ::= <blk_desc_marker> <blk_count> <blk_marker_data>  # RFC 959 5.4
<blk_eof_block> ::= <blk_desc_eof> <blk_count> <blk_data>  # RFC 959 5.4
<blk_marker_eof_block> ::= <blk_desc_marker_eof> <blk_count> <blk_marker_data>  # RFC 959 5.4
<blk_item> ::= <blk_block> | <blk_marker_block>  # RFC 959 5.4
# RFC 959 3.4: the EOF may be implied by the closing of the data connection (blocks without an EOF block)
<data_b> ::= <blk_item>* ( <blk_eof_block> | <blk_marker_eof_block> ) | <blk_item>+  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# violations of the block rules (C11, C12, C13): an undefined descriptor bit, a restart marker with a space or a control character, a header cut short
<blk_desc_undef> ::= r'[\x01-\x0f]'  # RFC 959 5.4
<blk_undef_block> ::= <blk_desc_undef> <blk_count> <blk_data>  # RFC 959 5.4
<blk_marker_space> ::= <blk_desc_marker> '\x00\x03' <pr_char> ' ' <pr_char>  # RFC 959 5.4
<blk_marker_ctrl> ::= <blk_desc_marker> '\x00\x03' <pr_char> r'[\x00-\x1f\x7f-\xff]' <pr_char>  # RFC 959 5.4
<blk_short_header> ::= <blk_desc_data> <blk_byte>  # RFC 959 5.4
<data_b_bad> ::= <blk_item>* ( <blk_undef_block> | <blk_marker_space> | <blk_marker_ctrl> ) <blk_eof_block> | <blk_item>* <blk_short_header>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# compressed mode (RFC 959 3.4.3): regular data 0nnnnnnn + n bytes (n positive), replicated byte 10nnnnnn + byte, filler 11nnnnnn,
# escape sequence: a zero byte and a descriptor code
<cmp_regular_len> ::= r'[\x01-\x7f]'  # RFC 959 5.4
<cmp_regular> ::= <cmp_regular_len> <blk_byte>{one_len(<cmp_regular_len>)}  # RFC 959 5.4
<cmp_replicated> ::= r'[\x81-\xbf]' <blk_byte>  # RFC 959 5.4
<cmp_filler> ::= r'[\xc1-\xff]'  # RFC 959 5.4
# the escape sequence's second byte holds the descriptor codes of block mode (same meaning, bits combine); a restart marker is followed by its marker string
<cmp_escape_eor> ::= '\x00\x80' | '\x00\xa0'  # RFC 959 5.4
<cmp_escape_eof> ::= '\x00\x40' | '\x00\xc0' | '\x00\x60' | '\x00\xe0'  # RFC 959 5.4
<cmp_marker_len> ::= r'[\x01-\x7f]'  # RFC 959 5.4
<cmp_marker_str> ::= <cmp_marker_len> <pr_char>{one_len(<cmp_marker_len>)}  # RFC 959 5.4
<cmp_escape_marker> ::= '\x00' <blk_desc_marker> <cmp_marker_str>  # RFC 959 5.4
<cmp_escape_marker_eof> ::= '\x00' <blk_desc_marker_eof> <cmp_marker_str>  # RFC 959 5.4
# suspect data without EOR, EOF or marker bit (descriptor 32, RFC 959 3.4.2): the escape 00 20
<cmp_escape_suspect> ::= '\x00\x20'  # RFC 959 5.4
<cmp_item> ::= <cmp_regular> | <cmp_replicated> | <cmp_filler> | <cmp_escape_eor> | <cmp_escape_suspect> | <cmp_escape_marker>  # RFC 959 5.4
# RFC 959 3.4: the EOF may be implied by the closing of the data connection
<data_c> ::= <cmp_item>* ( <cmp_escape_eof> | <cmp_escape_marker_eof> ) | <cmp_item>+  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# violations (C12, C13, C14): a data-byte string with count 0, a restart marker with a space or a control character
<cmp_zero_count> ::= '\x00\x00'  # RFC 959 5.4
<cmp_marker_space> ::= '\x00' <blk_desc_marker> '\x03' <pr_char> ' ' <pr_char>  # RFC 959 5.4
<cmp_marker_ctrl> ::= '\x00' <blk_desc_marker> '\x03' <pr_char> r'[\x00-\x1f\x7f-\xff]' <pr_char>  # RFC 959 5.4
<data_c_bad> ::= <cmp_item>* ( <cmp_zero_count> | <cmp_marker_space> | <cmp_marker_ctrl> ) <cmp_escape_eof>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# record structure in stream mode (RFC 959 3.1.2.2, 3.4.1): EOR = FF 01, EOF = FF 02, the data byte FF is doubled
<rec_char> ::= r'[\x00-\xfe]' | '\xff\xff'  # RFC 959 5.4
<rec_eor> ::= '\xff\x01'  # RFC 959 5.4
<rec_eof> ::= '\xff\x02'  # RFC 959 5.4
<rec_eor_eof> ::= '\xff\x03'  # RFC 959 5.4
<rec_item> ::= <rec_char> | <rec_eor> | <rec_eof> | <rec_eor_eof>  # RFC 959 5.4
<data_r> ::= <rec_item>+  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# page structure (RFC 959 3.1.2.3, Appendix I): header length, page index, data length, page type [, access control]
<pg_idx> ::= r'[\x00-\xff]'  # RFC 959 5.4
<pg_dlen> ::= r'[\x00-\xff]' := chr(random.randint(0, 32))  # RFC 959 5.4
<pg_data> ::= <blk_byte>{one_len(<pg_dlen>)}  # RFC 959 5.4
<pg_last> ::= '\x04' <pg_idx> '\x00' '\x00'  # RFC 959 5.4
<pg_simple> ::= '\x04' <pg_idx> <pg_dlen> '\x01' <pg_data>  # RFC 959 5.4
<pg_access> ::= '\x05' <pg_idx> <pg_dlen> '\x03' <blk_byte> <pg_data>  # RFC 959 5.4
<pg_descr_hlen> ::= r'[\x04-\x08]'  # RFC 959 5.4
<pg_descr_extra> ::= <blk_byte>{max(one_len(<pg_descr_hlen>) - 4, 0)}  # RFC 959 5.4
<pg_descriptor> ::= <pg_descr_hlen> <pg_idx> <pg_dlen> '\x02' <pg_descr_extra> <pg_data>  # RFC 959 5.4
<pg_page> ::= <pg_simple> | <pg_access> | <pg_descriptor>  # RFC 959 5.4
<data_p> ::= <pg_page>* <pg_last>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# violations (C7, C8, C9): a Last Page with header length other than 4 or data length other than 0, a Simple Page with header length other than 4,
# an Access Controlled Page with header length other than 5
<pg_last_bad> ::= '\x05' <pg_idx> '\x00' '\x00' <blk_byte> | '\x04' <pg_idx> '\x01' '\x00' <blk_byte>  # RFC 959 5.4
<pg_simple_bad> ::= '\x05' <pg_idx> <pg_dlen> '\x01' <blk_byte> <pg_data>  # RFC 959 5.4
<pg_access_bad> ::= '\x04' <pg_idx> <pg_dlen> '\x03' <pg_data> | '\x06' <pg_idx> <pg_dlen> '\x03' <blk_byte> <blk_byte> <pg_data>  # RFC 959 5.4
<data_p_bad> ::= <pg_page>* ( <pg_simple_bad> | <pg_access_bad> ) <pg_last> | <pg_page>* <pg_last_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# pages inside the blocks of block mode (<state_fmt_bp>, <state_fmtd_bp>) and the strings of compressed mode (<state_fmt_cp>, <state_fmtd_cp>), RFC 959 Appendix I:
# received: the syntax of the mode (<data_b>, <data_c>) and a where over the whole payload that reads the pages out of it (Last Page: header length 4, data
# length 0, last; Simple Page: header length 4; Access Controlled Page: header length 5); sent: every block (string) carries one whole page, its count equals the page
<data_bp> ::= <data_b>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
where forall <d> in <data_bp>: pages_ok_blocks(str(<d>))
<data_cp> ::= <data_c>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
where forall <d> in <data_cp>: pages_ok_compressed(str(<d>))
<pgb_count> ::= r'[\x00-\xff]{2}'  # RFC 959 5.4
<pgb_block> ::= <blk_desc_data> <pgb_count> <pg_page>  # RFC 959 5.4
where forall <b> in <pgb_block>: <b>.<pgb_count> == pg_count2(<b>.<pg_page>)
<pgb_last_block> ::= <blk_desc_eof> '\x00\x04' <pg_last>  # RFC 959 5.4
# restart markers (RFC 959 3.5, 3.4.2) travel in marker blocks that carry no page: every descriptor with bit 16, with and without the EOF bit
<pgb_last_nodesc> ::= <blk_desc_data> '\x00\x04' <pg_last>  # RFC 959 5.4
<data_bp_up> ::= ( <pgb_block> | <blk_marker_block> )* ( <pgb_last_block> | <pgb_last_nodesc> <blk_marker_eof_block> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<pg_bad_page> ::= <pg_simple_bad> | <pg_access_bad>  # RFC 959 5.4
<pgb_bad_block> ::= <blk_desc_data> <pgb_count> <pg_bad_page>  # RFC 959 5.4
where forall <b> in <pgb_bad_block>: <b>.<pgb_count> == pg_count2(<b>.<pg_bad_page>)
<pgb_last_bad_block> ::= <blk_desc_eof> '\x00\x05' <pg_last_bad>  # RFC 959 5.4
<data_bp_bad> ::= <pgb_block>* <pgb_bad_block> <pgb_last_block> | <pgb_block>* <pgb_last_bad_block> | <pgb_block>* ( <blk_marker_space> | <blk_marker_ctrl> ) <pgb_last_block>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<pgc_count> ::= r'[\x01-\x7f]'  # RFC 959 5.4
<pgc_item> ::= <pgc_count> <pg_page>  # RFC 959 5.4
where forall <c> in <pgc_item>: <c>.<pgc_count> == pg_count1(<c>.<pg_page>)
<data_cp_up> ::= ( <pgc_item> | <cmp_escape_marker> )* '\x04' <pg_last> ( <cmp_escape_eof> | <cmp_escape_marker_eof> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<pgc_bad_item> ::= <pgc_count> <pg_bad_page>  # RFC 959 5.4
where forall <c> in <pgc_bad_item>: <c>.<pgc_count> == pg_count1(<c>.<pg_bad_page>)
<data_cp_bad> ::= <pgc_item>* <pgc_bad_item> '\x04' <pg_last> <cmp_escape_eof> | <pgc_item>* '\x05' <pg_last_bad> <cmp_escape_eof> | <pgc_item>* ( <cmp_marker_space> | <cmp_marker_ctrl> ) '\x04' <pg_last> <cmp_escape_eof>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# ============================== EXCHANGE DEFINITIONS =======================================================
# RFC 959 4.2.1: 421 may be the reply to any command; every exchange below has its 421 alternative (control connection closes).
# RFC 959 5.4 Login: USER -> 331 | 230 | 332 | 530, 500, 501; RFC 2228 5.1: 232, 336
<rep_user_valid_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_a> ::= <Client:req_user_valid> <Server:rep_user_valid_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_b> ::= <Client:req_user_valid> <Server:rep_user_valid_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_c> ::= <Client:req_user_valid> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_d> ::= <r530> | <r500> | <r501>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_d> ::= <Client:req_user_valid> <Server:rep_user_valid_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_421> ::= <Client:req_user_valid> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1: USER again at any point -> 331 | 230 | 332 | 530, 500, 501
<rep_user_valid_again_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_again_a> ::= <Client:req_user_valid_again> <Server:rep_user_valid_again_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_again_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_again_b> ::= <Client:req_user_valid_again> <Server:rep_user_valid_again_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_again_c> ::= <Client:req_user_valid_again> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_again_d> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_again_d> ::= <Client:req_user_valid_again> <Server:rep_user_valid_again_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_again_421> ::= <Client:req_user_valid_again> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_valid_again> ::= <req_user_valid>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1: USER again in a logged-in state -> 331 | 230 | 332 | 530, 500, 501
<rep_user_valid_relog_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_relog_a> ::= <Client:req_user_valid_relog> <xfer_close_srv>? <Server:rep_user_valid_relog_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_relog_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_relog_b> ::= <Client:req_user_valid_relog> <xfer_close_srv>? <Server:rep_user_valid_relog_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_relog_c> ::= <Client:req_user_valid_relog> <xfer_close_srv>? <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_valid_relog_d> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_valid_relog_d> ::= <Client:req_user_valid_relog> <xfer_close_srv>? <Server:rep_user_valid_relog_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_valid_relog_421> ::= <Client:req_user_valid_relog> <xfer_close_srv>? <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_valid_relog> ::= <req_user_valid>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 Login: USER -> 331 | 230 | 332 | 530, 500, 501; RFC 2228 5.1: 232, 336
<rep_user_wrong_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_a> ::= <Client:req_user_wrong> <Server:rep_user_wrong_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_b> ::= <Client:req_user_wrong> <Server:rep_user_wrong_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_c> ::= <Client:req_user_wrong> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_d> ::= <r530> | <r500> | <r501>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_d> ::= <Client:req_user_wrong> <Server:rep_user_wrong_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_421> ::= <Client:req_user_wrong> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1: USER again at any point -> 331 | 230 | 332 | 530, 500, 501
<rep_user_wrong_again_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_again_a> ::= <Client:req_user_wrong_again> <Server:rep_user_wrong_again_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_again_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_again_b> ::= <Client:req_user_wrong_again> <Server:rep_user_wrong_again_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_again_c> ::= <Client:req_user_wrong_again> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_again_d> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_again_d> ::= <Client:req_user_wrong_again> <Server:rep_user_wrong_again_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_again_421> ::= <Client:req_user_wrong_again> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_wrong_again> ::= <req_user_wrong>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1: USER again in a logged-in state -> 331 | 230 | 332 | 530, 500, 501
<rep_user_wrong_relog_a> ::= <r331> | <r336>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_relog_a> ::= <Client:req_user_wrong_relog> <xfer_close_srv>? <Server:rep_user_wrong_relog_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_relog_b> ::= <r230> | <r232>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_relog_b> ::= <Client:req_user_wrong_relog> <xfer_close_srv>? <Server:rep_user_wrong_relog_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_relog_c> ::= <Client:req_user_wrong_relog> <xfer_close_srv>? <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_user_wrong_relog_d> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_user_wrong_relog_d> ::= <Client:req_user_wrong_relog> <xfer_close_srv>? <Server:rep_user_wrong_relog_d>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_user_wrong_relog_421> ::= <Client:req_user_wrong_relog> <xfer_close_srv>? <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<req_user_wrong_relog> ::= <req_user_wrong>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 Login: PASS -> 230 | 202 | 332 | 530, 500, 501, 503
<rep_pass_valid_a> ::= <r230> | <r202>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_valid_a> ::= <Client:req_pass_valid> <Server:rep_pass_valid_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_valid_b> ::= <Client:req_pass_valid> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_pass_valid_c> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_valid_c> ::= <Client:req_pass_valid> <Server:rep_pass_valid_c>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_valid_421> ::= <Client:req_pass_valid> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 Login: PASS -> 230 | 202 | 332 | 530, 500, 501, 503
<rep_pass_wrong_a> ::= <r230> | <r202>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_wrong_a> ::= <Client:req_pass_wrong> <Server:rep_pass_wrong_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_wrong_b> ::= <Client:req_pass_wrong> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_pass_wrong_c> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_wrong_c> ::= <Client:req_pass_wrong> <Server:rep_pass_wrong_c>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_wrong_421> ::= <Client:req_pass_wrong> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4: PASS out of sequence (no USER before) -> 503 is the expected reply
<rep_pass_noseq_a> ::= <r230> | <r202>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_noseq_a> ::= <Client:req_pass_wrong> <Server:rep_pass_noseq_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_noseq_b> ::= <Client:req_pass_wrong> <Server:r332>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_pass_noseq_c> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pass_noseq_c> ::= <Client:req_pass_wrong> <Server:rep_pass_noseq_c>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_pass_noseq_421> ::= <Client:req_pass_wrong> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 Login: ACCT -> 230 | 202 | 530, 500, 501, 503
<rep_acct_valid_a> ::= <r230> | <r202>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_valid_a> ::= <Client:req_acct_valid> <Server:rep_acct_valid_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_acct_valid_b> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_valid_b> ::= <Client:req_acct_valid> <Server:rep_acct_valid_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_acct_valid_421> ::= <Client:req_acct_valid> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 Login: ACCT -> 230 | 202 | 530, 500, 501, 503
<rep_acct_wrong_a> ::= <r230> | <r202>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_wrong_a> ::= <Client:req_acct_wrong> <Server:rep_acct_wrong_a>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<rep_acct_wrong_b> ::= <r530> | <r500> | <r501> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_wrong_b> ::= <Client:req_acct_wrong> <Server:rep_acct_wrong_b>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_acct_wrong_421> ::= <Client:req_acct_wrong> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1 / 5.4: ACCT may arrive at any time (outside the login sequence): 230, 202 | 530, 500, 501, 502, 503 (RFC 1123 4.1.2.13: MUST be supported except where the file system or operating system does not support it: not shown by a message)
<rep_acct_noseq_x> ::= <r230> | <r202> | <r530> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_noseq_x> ::= <Client:req_acct_noseq> <Server:rep_acct_noseq_x>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_acct_noseq_421> ::= <Client:req_acct_noseq> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 4.1.1 / 5.4: ACCT may arrive at any time (outside the login sequence): 230, 202 | 530, 500, 501, 502, 503 (RFC 1123 4.1.2.13: MUST be supported except where the file system or operating system does not support it: not shown by a message)
<rep_acct_noseq_wrong_x> ::= <r230> | <r202> | <r530> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_acct_noseq_wrong_x> ::= <Client:req_acct_noseq_wrong> <Server:rep_acct_noseq_wrong_x>  # RFC 959 4.1.1, 5.3.1, 5.4 login
<ex_acct_noseq_wrong_421> ::= <Client:req_acct_noseq_wrong> <Server:r421>  # RFC 959 4.1.1, 5.3.1, 5.4 login
# RFC 959 5.4 / 4.2: a command needing login before USER/PASS -> 530
<ex_unauth_x> ::= <Client:req_unauth> <Server:rep_any_resp>  # RFC 959 4.1.1, 5.4: commands before login get 530
<ex_unauth_421> ::= <Client:req_unauth> <Server:r421>  # RFC 959 4.1.1, 5.4: commands before login get 530
<req_unauth> ::= <req_cwd> | <req_cdup> | <req_dele> | <req_mkd> | <req_list> | <req_rnfr> | <req_pwd> | <req_smnt> | <req_stou> | <req_appe> | <req_nlst> | <req_mdtm> | <req_size> | <req_mlst> | <req_mlsd> | <req_rmd> | <req_rnto_noseq>  # RFC 959 4.1.1, 5.4: commands before login get 530
# RFC 959 5.4 / 4.2: RETR, STOR, REST before USER/PASS -> 530 | 500, 501, 503 (no 502: mandatory)
<ex_unauth_m_x> ::= <Client:req_unauth_m> <Server:rep_any_resp>  # RFC 959 4.1.1, 5.4: commands before login get 530
<ex_unauth_m_421> ::= <Client:req_unauth_m> <Server:r421>  # RFC 959 4.1.1, 5.4: commands before login get 530
<req_unauth_m> ::= <req_retr_any> | <req_stor> | <req_rest>  # RFC 959 4.1.1, 5.4: commands before login get 530
# RFC 959 5.4: PORT before login -> 530 | 500, 501 (no 502: mandatory)
<ex_unauth_port_x> ::= <Client:req_unauth_port> <Server:rep_any_resp>  # RFC 959 4.1.1, 5.4: commands before login get 530
<ex_unauth_port_421> ::= <Client:req_unauth_port> <Server:r421>  # RFC 959 4.1.1, 5.4: commands before login get 530
<req_unauth_port> ::= <req_port>  # RFC 959 4.1.1, 5.4: commands before login get 530
# RFC 959 5.4: PASV before login -> 530 | 500, 501 (no 502: mandatory)
<ex_unauth_pasv_x> ::= <Client:req_unauth_pasv> <Server:rep_any_resp>  # RFC 959 4.1.1, 5.4: commands before login get 530
<ex_unauth_pasv_421> ::= <Client:req_unauth_pasv> <Server:r421>  # RFC 959 4.1.1, 5.4: commands before login get 530
<req_unauth_pasv> ::= <req_pasv>  # RFC 959 4.1.1, 5.4: commands before login get 530
# RFC 959 5.4: transfer parameter commands before login: 200, 202 | 530 | 500, 501, 504
<ex_unauth_param_x> ::= <Client:req_unauth_param> <Server:rep_any_resp>  # RFC 959 4.1.1, 5.4: commands before login get 530
<ex_unauth_param_421> ::= <Client:req_unauth_param> <Server:r421>  # RFC 959 4.1.1, 5.4: commands before login get 530
<req_unauth_param> ::= <req_type_mandatory> | <req_type_optional> | <req_stru_file> | <req_mode_stream> | <req_allo> | <req_site>  # RFC 959 4.1.1, 5.4: commands before login get 530
# RFC 959 5.4 Logout: QUIT -> 221 | 500
<ex_quit_a> ::= <Client:req_quit> <Server:r221>  # RFC 959 4.1.1, 5.4
<ex_quit_b> ::= <Client:req_quit> <Server:r500>  # RFC 959 4.1.1, 5.4
<ex_quit_421> ::= <Client:req_quit> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 959 5.4 Logout: REIN -> 220 | 500, 502 (REIN is in neither RFC 959 5.1 nor RFC 1123 4.1.2.13: 502 is the reply of a command a server does not implement, RFC 959 4.2)
<ex_rein_a> ::= <Client:req_rein> <xfer_close_srv>? <Server:r220>  # RFC 959 4.1.1, 5.4
<rep_rein_b> ::= <r500> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rein_b> ::= <Client:req_rein> <xfer_close_srv>? <Server:rep_rein_b>  # RFC 959 4.1.1, 5.4
<ex_rein_421> ::= <Client:req_rein> <xfer_close_srv>? <Server:r421>  # RFC 959 4.1.1, 5.4
<ex_rein_120> ::= <Client:req_rein> <xfer_close_srv>? <Server:r120> <Server:r220>  # RFC 959 4.1.1, 5.4
# RFC 959 5.4: CWD -> 250 | 500, 501, 502, 530, 550
<rep_cwd_553> ::= <r553>  # [PFB-FTP-T5] see README.md
where forall <x> in <rep_cwd_553>: tolerated("cwd_reply_553")  # [PFB-FTP-T5] see README.md
<rep_cwd_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550> | <rep_cwd_553>  # [PFB-FTP-T5] see README.md
<ex_cwd_x> ::= <Client:req_cwd> <Server:rep_cwd_x>  # RFC 959 4.1.1, 5.4
<ex_cwd_421> ::= <Client:req_cwd> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 2640 3.1, RFC 3659 2.2: pathname with CR NUL, doubled IAC -> CWD replies
<rep_cwd_special_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550> | <rep_cwd_553>  # [PFB-FTP-T5] see README.md
<ex_cwd_special_x> ::= <Client:req_cwd_special> <Server:rep_cwd_special_x>  # RFC 959 4.1.1, 5.4
<ex_cwd_special_421> ::= <Client:req_cwd_special> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 2640 3.1: pathname foo CR NUL LF boo -> CWD replies, a second reply where the server splits the line
<rep_cwd_cr_lf_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550> | <rep_cwd_553>  # [PFB-FTP-T5] see README.md
<ex_cwd_cr_lf_x> ::= <Client:req_cwd_cr_lf> <Server:rep_cwd_cr_lf_x> <Server:rep_cwd_second>?  # RFC 959 4.1.1, 5.4
<ex_cwd_cr_lf_421> ::= <Client:req_cwd_cr_lf> <Server:r421> <Server:rep_cwd_second>?  # RFC 959 4.1.1, 5.4
<rep_cwd_second> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550> | <rep_cwd_553>  # [PFB-FTP-T5] see README.md
# RFC 2640 3.1: an extra SP belongs to the pathname (the name does not exist: no 250)
<rep_cwd_sp_x> ::= <r500> | <r501> | <r502> | <r530> | <r550> | <r450> | <r553>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_cwd_sp_x> ::= <Client:req_cwd_sp> <Server:rep_cwd_sp_x>  # RFC 959 4.1.1, 5.4
<ex_cwd_sp_421> ::= <Client:req_cwd_sp> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 3659 2.2 / RFC 854: lone IAC in a pathname (violation)
<rep_cwd_iac_lone_x> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r250>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_cwd_iac_lone_x> ::= <Client:req_cwd_iac_lone> <Server:rep_cwd_iac_lone_x>  # RFC 959 4.1.1, 5.4
<ex_cwd_iac_lone_421> ::= <Client:req_cwd_iac_lone> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 2640 3.1 / RFC 854: CR in a pathname without NUL (violation)
<rep_cwd_cr_bare_x> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r250>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_cwd_cr_bare_x> ::= <Client:req_cwd_cr_bare> <Server:rep_cwd_cr_bare_x>  # RFC 959 4.1.1, 5.4
<ex_cwd_cr_bare_421> ::= <Client:req_cwd_cr_bare> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 959 5.4 + errata 4869 / Appendix II: CDUP replies are those of CWD (250)
<rep_cdup_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_cdup_x> ::= <Client:req_cdup> <Server:rep_cdup_x>  # RFC 959 4.1.1, 5.4
<ex_cdup_421> ::= <Client:req_cdup> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 959 5.4: SMNT -> 202, 250 | 500, 501, 502, 530, 550
<rep_smnt_x> ::= <r202> | <r250> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_smnt_x> ::= <Client:req_smnt> <Server:rep_smnt_x>  # RFC 959 4.1.1, 5.4
<ex_smnt_421> ::= <Client:req_smnt> <Server:r421>  # RFC 959 4.1.1, 5.4
# RFC 959 5.4: MKD -> 257 | 500, 501, 502, 530, 550
<rep_mkd_x> ::= <r257> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mkd_x> ::= <Client:req_mkd> <Server:rep_mkd_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_mkd_421> ::= <Client:req_mkd> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 Appendix II (errata 553, example 521): MKD of an existing directory is rejected
<rep_mkd_existing_x> ::= <r500> | <r501> | <r502> | <r530> | <r550> | <r553> | <r521>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mkd_existing_x> ::= <Client:req_mkd_existing> <Server:rep_mkd_existing_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_mkd_existing_421> ::= <Client:req_mkd_existing> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RMD -> 250 | 500, 501, 502, 530, 550; the replies of its file analogue DELE (450)
<rep_rmd_x> ::= <r250> | <r450> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rmd_x> ::= <Client:req_rmd> <Server:rep_rmd_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rmd_421> ::= <Client:req_rmd> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: PWD -> 257 | 500, 501, 502, 550
<rep_pwd_x> ::= <r257> | <r500> | <r501> | <r502> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pwd_x> ::= <Client:req_pwd> <Server:rep_pwd_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_pwd_421> ::= <Client:req_pwd> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.3.1: PWD takes no argument (violation)
<rep_pwd_arg_x> ::= <r257> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pwd_arg_x> ::= <Client:req_pwd_arg> <Server:rep_pwd_arg_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_pwd_arg_421> ::= <Client:req_pwd_arg> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 5797 2.5 historic XCUP = CDUP
<rep_xcup_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_xcup_x> ::= <Client:req_xcup> <Server:rep_xcup_x>  # RFC 5797 2.5 historic X-form commands
<ex_xcup_421> ::= <Client:req_xcup> <Server:r421>  # RFC 5797 2.5 historic X-form commands
# RFC 5797 2.5 historic XCWD = CWD
<rep_xcwd_x> ::= <r250> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_xcwd_x> ::= <Client:req_xcwd> <Server:rep_xcwd_x>  # RFC 5797 2.5 historic X-form commands
<ex_xcwd_421> ::= <Client:req_xcwd> <Server:r421>  # RFC 5797 2.5 historic X-form commands
# RFC 5797 2.5 historic XMKD = MKD
<rep_xmkd_x> ::= <r257> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_xmkd_x> ::= <Client:req_xmkd> <Server:rep_xmkd_x>  # RFC 5797 2.5 historic X-form commands
<ex_xmkd_421> ::= <Client:req_xmkd> <Server:r421>  # RFC 5797 2.5 historic X-form commands
# RFC 5797 2.5 historic XPWD = PWD
<rep_xpwd_x> ::= <r257> | <r500> | <r501> | <r502> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_xpwd_x> ::= <Client:req_xpwd> <Server:rep_xpwd_x>  # RFC 5797 2.5 historic X-form commands
<ex_xpwd_421> ::= <Client:req_xpwd> <Server:r421>  # RFC 5797 2.5 historic X-form commands
# RFC 5797 2.5 historic XRMD = RMD
<rep_xrmd_x> ::= <r250> | <r450> | <r500> | <r501> | <r502> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_xrmd_x> ::= <Client:req_xrmd> <Server:rep_xrmd_x>  # RFC 5797 2.5 historic X-form commands
<ex_xrmd_421> ::= <Client:req_xrmd> <Server:r421>  # RFC 5797 2.5 historic X-form commands
# RFC 959 5.4: DELE -> 250 | 450, 550 | 500, 501, 502, 530
<rep_dele_x> ::= <r250> | <r450> | <r550> | <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_dele_x> ::= <Client:req_dele> <Server:rep_dele_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_dele_421> ::= <Client:req_dele> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RNFR -> 350 | 450, 550, 500, 501, 502, 530
<ex_rnfr_a> ::= <Client:req_rnfr> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rnfr_b> ::= <r450> | <r550> | <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rnfr_b> ::= <Client:req_rnfr> <Server:rep_rnfr_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rnfr_421> ::= <Client:req_rnfr> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RNFR -> 350 | 450, 550, 500, 501, 502, 530 (a data connection is prepared: it stays prepared)
<ex_rnfr_d_a> ::= <Client:req_rnfr_d> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rnfr_d_b> ::= <r450> | <r550> | <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rnfr_d_b> ::= <Client:req_rnfr_d> <Server:rep_rnfr_d_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rnfr_d_421> ::= <Client:req_rnfr_d> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rnfr_d> ::= <req_rnfr>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RNFR -> 350 | 450, 550, 500, 501, 502, 530 (after EPSV ALL)
# RFC 959 5.4: RNTO -> 250 | 532, 553, 500, 501, 502, 503, 530
<rep_rnto_x> ::= <r250> | <r532> | <r553> | <r332> | <r500> | <r501> | <r502> | <r503> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rnto_x> ::= <Client:req_rnto> <Server:rep_rnto_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rnto_421> ::= <Client:req_rnto> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RNTO -> 250 | 532, 553, 500, 501, 502, 503, 530 (the prepared data connection stays)
<rep_rnto_data_x> ::= <r250> | <r532> | <r553> | <r332> | <r500> | <r501> | <r502> | <r503> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rnto_data_x> ::= <Client:req_rnto_d> <Server:rep_rnto_data_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rnto_data_421> ::= <Client:req_rnto_d> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<req_rnto_d> ::= <req_rnto>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RNTO -> 250 | 532, 553, 500, 501, 502, 503, 530 (EPSV ALL stays in force)
# RFC 959 4.1.3 / 5.4: RNTO without RNFR before (violation): every reply
<rep_rnto_noseq_x> ::= <r250> | <r532> | <r553> | <r332> | <r500> | <r501> | <r502> | <r503> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rnto_noseq_x> ::= <Client:req_rnto_noseq> <Server:rep_rnto_noseq_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rnto_noseq_421> ::= <Client:req_rnto_noseq> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 3.1.1.1, 3.1.1.5.1, 5.1, RFC 1123 4.1.2.1: TYPE A, A N, I, L 8 must be accepted (200)
<ex_type_mandatory_x> ::= <Client:req_type_mandatory> <Server:r200>  # RFC 959 3.1.1, 5.3.2
<ex_type_mandatory_421> ::= <Client:req_type_mandatory> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 3.1.1.2: TYPE E -> 200 | 500, 501, 504, 530 (EBCDIC data differences are not modeled)
<ex_type_ebcdic_a> ::= <Client:req_type_ebcdic> <Server:r200>  # RFC 959 3.1.1, 5.3.2
<rep_type_ebcdic_b> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_type_ebcdic_b> ::= <Client:req_type_ebcdic> <Server:rep_type_ebcdic_b>  # RFC 959 3.1.1, 5.3.2
<ex_type_ebcdic_421> ::= <Client:req_type_ebcdic> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 5.4: TYPE -> 200 | 500, 501, 504, 530 (other types and forms)
<rep_type_optional_x> ::= <r200> | <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_type_optional_x> ::= <Client:req_type_optional> <Server:rep_type_optional_x>  # RFC 959 3.1.1, 5.3.2
<ex_type_optional_421> ::= <Client:req_type_optional> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 5.3.2: TYPE with a code outside A E I L / an unknown form code (violation)
<rep_type_invalid_x> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_type_invalid_x> ::= <Client:req_type_invalid> <Server:rep_type_invalid_x>  # RFC 959 3.1.1, 5.3.2
<ex_type_invalid_421> ::= <Client:req_type_invalid> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 3.1.1: TYPE L without byte size (violation)
<rep_type_l_nosize_x> ::= <r200> | <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_type_l_nosize_x> ::= <Client:req_type_l_nosize> <Server:rep_type_l_nosize_x>  # RFC 959 3.1.1, 5.3.2
<ex_type_l_nosize_421> ::= <Client:req_type_l_nosize> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 3.1.1.4: byte size not a decimal integer (violation)
<rep_type_l_nonnumeric_x> ::= <r200> | <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_type_l_nonnumeric_x> ::= <Client:req_type_l_nonnumeric> <Server:rep_type_l_nonnumeric_x>  # RFC 959 3.1.1, 5.3.2
<ex_type_l_nonnumeric_421> ::= <Client:req_type_l_nonnumeric> <Server:r421>  # RFC 959 3.1.1, 5.3.2
# RFC 959 5.1: STRU F is a default every host accepts (200)
<ex_stru_file_x> ::= <Client:req_stru_file> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_stru_file_421> ::= <Client:req_stru_file> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.4: STRU R -> 200 | 500, 501, 504, 530
<ex_stru_r_a> ::= <Client:req_stru_r> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<rep_stru_r_b> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_stru_r_b> ::= <Client:req_stru_r> <Server:rep_stru_r_b>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_stru_r_421> ::= <Client:req_stru_r> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.4: STRU P -> 200 | 500, 501, 504, 530
<ex_stru_p_a> ::= <Client:req_stru_p> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<rep_stru_p_b> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_stru_p_b> ::= <Client:req_stru_p> <Server:rep_stru_p_b>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_stru_p_421> ::= <Client:req_stru_p> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.3.2: STRU with a code outside F R P (violation)
<rep_stru_invalid_x> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_stru_invalid_x> ::= <Client:req_stru_invalid> <Server:rep_stru_invalid_x>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_stru_invalid_421> ::= <Client:req_stru_invalid> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.1: MODE S is a default every host accepts (200)
<ex_mode_stream_x> ::= <Client:req_mode_stream> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_mode_stream_421> ::= <Client:req_mode_stream> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.4: MODE B -> 200 | 500, 501, 504, 530
<ex_mode_b_a> ::= <Client:req_mode_b> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<rep_mode_b_b> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mode_b_b> ::= <Client:req_mode_b> <Server:rep_mode_b_b>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_mode_b_421> ::= <Client:req_mode_b> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.4: MODE C -> 200 | 500, 501, 504, 530
<ex_mode_c_a> ::= <Client:req_mode_c> <Server:r200>  # RFC 959 3.1.2, 3.4, 5.3.2
<rep_mode_c_b> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mode_c_b> ::= <Client:req_mode_c> <Server:rep_mode_c_b>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_mode_c_421> ::= <Client:req_mode_c> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.3.2: MODE with a code outside S B C (violation)
<rep_mode_invalid_x> ::= <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mode_invalid_x> ::= <Client:req_mode_invalid> <Server:rep_mode_invalid_x>  # RFC 959 3.1.2, 3.4, 5.3.2
<ex_mode_invalid_421> ::= <Client:req_mode_invalid> <Server:r421>  # RFC 959 3.1.2, 3.4, 5.3.2
# RFC 959 5.4: ALLO -> 200, 202 | 500, 501, 504, 530
<rep_allo_x> ::= <r200> | <r202> | <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_allo_x> ::= <Client:req_allo> <Server:rep_allo_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_allo_421> ::= <Client:req_allo> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3: ALLO first argument not a decimal integer (violation)
<rep_allo_nonnumeric_x> ::= <r200> | <r202> | <r500> | <r501> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_allo_nonnumeric_x> ::= <Client:req_allo_nonnumeric> <Server:rep_allo_nonnumeric_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_allo_nonnumeric_421> ::= <Client:req_allo_nonnumeric> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.3.1: ALLO with a malformed optional part R SP <decimal-integer> (violation)
<rep_allo_bad_record_x> ::= <r200> | <r202> | <r500> | <r501> | <r502> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_allo_bad_record_x> ::= <Client:req_allo_bad_record> <Server:rep_allo_bad_record_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_allo_bad_record_421> ::= <Client:req_allo_bad_record> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3 / 5.3.1: RETR, STOR, APPE, RNFR, MKD, RMD, DELE without their argument (violation)
<rep_noarg_x> ::= <r500> | <r501> | <r502> | <r504> | <r530> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r532> | <r332> | <r551> | <r552> | <r553>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_noarg_x> ::= <Client:req_noarg> <Server:rep_noarg_x>  # RFC 959 5.4
<ex_noarg_421> ::= <Client:req_noarg> <Server:r421>  # RFC 959 5.4
# RFC 959 4.1.3 / 5.3.1: RETR, STOR without their argument (violation; mandatory commands, RFC 5797 2.4: no 502)
<rep_noarg_rs_x> ::= <r500> | <r501> | <r504> | <r530> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r532> | <r332> | <r551> | <r552> | <r553>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_noarg_rs_x> ::= <Client:req_noarg_rs> <Server:rep_noarg_rs_x>  # RFC 959 5.4
<ex_noarg_rs_421> ::= <Client:req_noarg_rs> <Server:r421>  # RFC 959 5.4
# RFC 959 4.1.3 / 5.3.1: ALLO, REST without their argument (violation; the spec defines no reaction: every reply)
<ex_noarg_m_x> ::= <Client:req_noarg_m> <Server:rep_any_resp>  # RFC 959 5.4
<ex_noarg_m_421> ::= <Client:req_noarg_m> <Server:r421>  # RFC 959 5.4
where forall <e> in <ex_port_a>: not restricted(<e>)
where forall <e> in <ex_port_b>: table_or_restricted(<e>, '500,501,530')
# RFC 959 5.4: PORT -> 200 | 500, 501, 530 (after EPSV ALL: rejected, RFC 2428 3)
<ex_port_a> ::= <Client:req_port> <Server:r200>  # RFC 959 4.1.2, 5.3.2, 5.4
<rep_port_b> ::= <r500> | <r501> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r502> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_port_b> ::= <Client:req_port> <Server:rep_port_b>  # RFC 959 4.1.2, 5.3.2, 5.4
<ex_port_421> ::= <Client:req_port> <Server:r421>  # RFC 959 4.1.2, 5.3.2, 5.4
where forall <e> in <ex_port_range_a>: not restricted(<e>)
where forall <e> in <ex_port_range_b>: table_or_restricted(<e>, '500,501,530')
# RFC 959 5.3.2: PORT component above 255 (violation)
<ex_port_range_a> ::= <Client:req_port_out_of_range> <Server:r200>  # RFC 959 4.1.2, 5.3.2, 5.4
<rep_port_range_b> ::= <r500> | <r501> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r502> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_port_range_b> ::= <Client:req_port_out_of_range> <Server:rep_port_range_b>  # RFC 959 4.1.2, 5.3.2, 5.4
<ex_port_range_421> ::= <Client:req_port_out_of_range> <Server:r421>  # RFC 959 4.1.2, 5.3.2, 5.4
# RFC 959 5.3.1: PASV takes no argument (violation): 501 or the data connection (after EPSV ALL every negative reply: RFC 2428 3)
<ex_pasv_arg_a> ::= <Client:req_pasv_arg> <Server:r227>  # RFC 959 4.1.2, 5.3.2, 5.4
<rep_pasv_arg_b> ::= <r500> | <r501> | <r530> | <r550> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r502> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pasv_arg_b> ::= <Client:req_pasv_arg> <Server:rep_pasv_arg_b>  # RFC 959 4.1.2, 5.3.2, 5.4
<ex_pasv_arg_421> ::= <Client:req_pasv_arg> <Server:r421>  # RFC 959 4.1.2, 5.3.2, 5.4
where forall <e> in <ex_pasv_arg_a>: not restricted(<e>)
where forall <e> in <ex_pasv_arg_b>: table_or_restricted(<e>, '500,501,530,550')
where forall <e> in <ex_pasv_a>: not restricted(<e>)
where forall <e> in <ex_pasv_b>: table_or_restricted(<e>, '')
# RFC 1123 4.1.2.6: PASV MUST be implemented: 227 (after EPSV ALL: rejected, RFC 2428 3)
<ex_pasv_a> ::= <Client:req_pasv> <Server:r227>  # RFC 959 4.1.2, 5.3.2, 5.4
<rep_pasv_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pasv_b> ::= <Client:req_pasv> <Server:rep_pasv_b>  # RFC 959 4.1.2, 5.3.2, 5.4
<ex_pasv_421> ::= <Client:req_pasv> <Server:r421>  # RFC 959 4.1.2, 5.3.2, 5.4
where forall <e> in <ex_eprt_v4_a>: not restricted(<e>)
where forall <e> in <ex_eprt_v4_b>: table_or_restricted(<e>, '500,501,502,522,530')
# RFC 2428 2: EPRT (AF 1) -> 200 | 500, 501, 502, 522, 530
<ex_eprt_v4_a> ::= <Client:req_eprt_v4> <Server:r200>  # RFC 2428 2, 3
<rep_eprt_v4_b> ::= <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_v4_b> ::= <Client:req_eprt_v4> <Server:rep_eprt_v4_b>  # RFC 2428 2, 3
<ex_eprt_v4_421> ::= <Client:req_eprt_v4> <Server:r421>  # RFC 2428 2, 3
# AF 2 EPRT (<ex_eprt_v6_b>, <ex_eprt_v6_delim_b>): RFC 2428 2 names no mandatory reply for an IPv6 argument a server will not use (500 and 501 'are sufficient to handle most errors', 522 only for an unsupported protocol): 500, 501, 502, 522 and 530 are accepted until the session showed EPRT (FEAT or an earlier 200); after that only 200 or 522 (where on <ex_eprt_v6_b>, <ex_eprt_v6_delim_b>).
where forall <e> in <ex_eprt_v6_a>: not restricted(<e>)
where forall <e> in <ex_eprt_v6_b>: table_or_restricted(<e>, '500,501,502,522,530')
# RFC 2428 2: EPRT (AF 2) -> 200 | 500, 501, 502, 522, 530
<ex_eprt_v6_a> ::= <Client:req_eprt_v6> <Server:r200>  # RFC 2428 2, 3
<rep_eprt_v6_b> ::= <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_v6_b> ::= <Client:req_eprt_v6> <Server:rep_eprt_v6_b>  # RFC 2428 2, 3
<ex_eprt_v6_421> ::= <Client:req_eprt_v6> <Server:r421>  # RFC 2428 2, 3
where forall <e> in <ex_eprt_v4_delim_a>: not restricted(<e>)
where forall <e> in <ex_eprt_v4_delim_b>: table_or_restricted(<e>, '500,501,502,522,530')
# RFC 2428 2: EPRT (AF 1) with a delimiter other than '|' (33-126) -> 200 | 500, 501, 502, 522, 530
<ex_eprt_v4_delim_a> ::= <Client:req_eprt_v4_delim> <Server:r200>  # RFC 2428 2, 3
<rep_eprt_v4_delim_b> ::= <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_v4_delim_b> ::= <Client:req_eprt_v4_delim> <Server:rep_eprt_v4_delim_b>  # RFC 2428 2, 3
<ex_eprt_v4_delim_421> ::= <Client:req_eprt_v4_delim> <Server:r421>  # RFC 2428 2, 3
where forall <e> in <ex_eprt_v6_delim_a>: not restricted(<e>)
where forall <e> in <ex_eprt_v6_delim_b>: table_or_restricted(<e>, '500,501,502,522,530')
# RFC 2428 2: EPRT (AF 2) with a delimiter other than '|' (33-126)
<ex_eprt_v6_delim_a> ::= <Client:req_eprt_v6_delim> <Server:r200>  # RFC 2428 2, 3
<rep_eprt_v6_delim_b> ::= <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_v6_delim_b> ::= <Client:req_eprt_v6_delim> <Server:rep_eprt_v6_delim_b>  # RFC 2428 2, 3
<ex_eprt_v6_delim_421> ::= <Client:req_eprt_v6_delim> <Server:r421>  # RFC 2428 2, 3
# RFC 2428 2: EPRT with an unknown network protocol -> 522 (mandatory where EPRT is advertised)
<ex_eprt_af_x> ::= <Client:req_eprt_unsupported_af> <Server:r522>  # RFC 2428 2, 3
<rep_eprt_af_y> ::= <r200> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_af_y> ::= <Client:req_eprt_unsupported_af> <Server:rep_eprt_af_y>  # RFC 2428 2, 3
<ex_eprt_af_421> ::= <Client:req_eprt_unsupported_af> <Server:r421>  # RFC 2428 2, 3
where forall <e> in <ex_eprt_af_y>: reply_code_of(<e>) != '200' or not restricted(<e>)
where forall <e> in <ex_eprt_af_y>: table_or_restricted(<e>, '200,500,501,502,530')
where forall <e> in <ex_eprt_incomplete_a>: not restricted(<e>)
where forall <e> in <ex_eprt_incomplete_b>: table_or_restricted(<e>, '500,501,502,522,530')
# RFC 2428 2: EPRT missing the port (violation)
<ex_eprt_incomplete_a> ::= <Client:req_eprt_incomplete> <Server:r200>  # RFC 2428 2, 3
<rep_eprt_incomplete_b> ::= <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_incomplete_b> ::= <Client:req_eprt_incomplete> <Server:rep_eprt_incomplete_b>  # RFC 2428 2, 3
<ex_eprt_incomplete_421> ::= <Client:req_eprt_incomplete> <Server:r421>  # RFC 2428 2, 3
# RFC 2428 2: EPRT without the single SP, with a delimiter outside 33-126, a non-IANA net-prt, or the wrong address format (violations)
<rep_eprt_malformed_x> ::= <r200> | <r500> | <r501> | <r502> | <r522> | <r530> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r503> | <r504> | <r521> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_eprt_malformed_x> ::= <Client:req_eprt_malformed> <Server:rep_eprt_malformed_x>  # RFC 2428 2, 3
<ex_eprt_malformed_421> ::= <Client:req_eprt_malformed> <Server:r421>  # RFC 2428 2, 3
where forall <e> in <ex_eprt_malformed_x>: reply_code_of(<e>) != '200' or not restricted(<e>)
where forall <e> in <ex_eprt_malformed_x>: table_or_restricted(<e>, '200,500,501,502,522,530')
# RFC 2428 3: EPSV -> 229 | 500, 501, 502, 522, 530
<ex_epsv_a> ::= <Client:req_epsv> <Server:r229>  # RFC 2428 2, 3
<rep_epsv_b> ::= <r500> | <r501> | <r502> | <r522> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_epsv_b> ::= <Client:req_epsv> <Server:rep_epsv_b>  # RFC 2428 2, 3
<ex_epsv_421> ::= <Client:req_epsv> <Server:r421>  # RFC 2428 2, 3
# RFC 2428 3: EPSV with an unsupported protocol -> 522 (mandatory where EPSV is advertised)
<ex_epsv_unsupported_x> ::= <Client:req_epsv_unsupported> <Server:r522>  # RFC 2428 2, 3
<rep_epsv_unsupported_y> ::= <r200> | <r229> | <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_epsv_unsupported_y> ::= <Client:req_epsv_unsupported> <Server:rep_epsv_unsupported_y>  # RFC 2428 2, 3
<ex_epsv_unsupported_421> ::= <Client:req_epsv_unsupported> <Server:r421>  # RFC 2428 2, 3
# RFC 2428 3: EPSV ALL -> 200 (no code named: any positive completion reply); the restriction that follows (PORT, PASV, EPRT rejected until REIN) is checked by `where restricted` on the replies of those commands in every state
<rep_epsv_all_a> ::= <r200> | <r202> | <r211> | <r212> | <r213> | <r214> | <r220> | <r221> | <r225> | <r226> | <r227> | <r229> | <r230> | <r232> | <r234> | <r235> | <r250> | <r257>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_epsv_all_a> ::= <Client:req_epsv_all> <Server:rep_epsv_all_a>  # RFC 2428 2, 3
<rep_epsv_all_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_epsv_all_b> ::= <Client:req_epsv_all> <Server:rep_epsv_all_b>  # RFC 2428 2, 3
<ex_epsv_all_421> ::= <Client:req_epsv_all> <Server:r421>  # RFC 2428 2, 3
# RFC 2428 3: after EPSV ALL, PORT is rejected
# RFC 2428 3: after EPSV ALL, PORT_OUT_OF_RANGE is rejected
# RFC 2428 3: after EPSV ALL, PASV is rejected
# RFC 2428 3: after EPSV ALL, EPRT_V4 is rejected
# RFC 2428 3: after EPSV ALL, EPRT_V6 is rejected
# RFC 2428 3: after EPSV ALL, EPRT_MALFORMED is rejected
# RFC 2428 3: EPSV stays allowed after EPSV ALL
# RFC 2428 3: EPSV ALL is itself an EPSV command: it stays allowed
# RFC 959 5.4: REST -> 350 | 500, 501, 502, 530; RFC 3659 5.3 rest-response = 350 / error-response
<rep_err_after_rest> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # [PFB-FTP-C1] see README.md
where forall <x> in <rep_err_after_rest>: rest_accepted_before(<x>)  # [PFB-FTP-C1] see README.md
<ex_rest_a> ::= <Client:req_rest> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rest_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rest_b> ::= <Client:req_rest> <Server:rep_rest_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rest_421> ::= <Client:req_rest> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: REST -> 350 | error (after EPSV ALL: the restriction stays in force)
# RFC 959 4.1.3: REST must be followed by the transfer command (violation): every reply
<rep_pwd_after_rest_x> ::= <r200> | <r211> | <r214> | <r250> | <r257> | <r500> | <r501> | <r502> | <r503> | <r530> | <r550> | <r450> | <r451> | <r452> | <r553> | <r425> | <r426>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pwd_after_rest_x> ::= <Client:req_pwd_after_rest> <Server:rep_pwd_after_rest_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_pwd_after_rest_421> ::= <Client:req_pwd_after_rest> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3: RNFR must be followed by RNTO (violation): every reply
<rep_pwd_after_rnfr_x> ::= <r200> | <r211> | <r214> | <r250> | <r257> | <r500> | <r501> | <r502> | <r503> | <r530> | <r550> | <r450> | <r451> | <r452> | <r553> | <r425> | <r426>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pwd_after_rnfr_x> ::= <Client:req_pwd_after_rnfr> <Server:rep_pwd_after_rnfr_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_pwd_after_rnfr_421> ::= <Client:req_pwd_after_rnfr> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 3659 5.3 / RFC 959 3.5: REST with a malformed marker (nondigit) after EPSV ALL (violation): the EPSV ALL restriction stays in force
# RFC 3659 5.3 / RFC 959 3.5: REST with a malformed marker (space) after EPSV ALL (violation): the EPSV ALL restriction stays in force
# RFC 3659 5.3 / RFC 959 3.5: REST with a malformed marker (nonprintable) after EPSV ALL (violation): the EPSV ALL restriction stays in force
# RFC 3659 5.3: REST with a parameter that is not 1*DIGIT (violation): an error reply once REST STREAM is advertised; RFC 959 3.4.2 markers elsewhere
<ex_rest_nondigit_a> ::= <Client:req_rest_nondigit> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rest_nondigit_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rest_nondigit_b> ::= <Client:req_rest_nondigit> <Server:rep_rest_nondigit_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rest_nondigit_421> ::= <Client:req_rest_nondigit> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 3.4.2: restart marker with a space (violation)
<ex_rest_space_a> ::= <Client:req_rest_space> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rest_space_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rest_space_b> ::= <Client:req_rest_space> <Server:rep_rest_space_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rest_space_421> ::= <Client:req_rest_space> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 3.5: restart marker with a non-printable character (violation)
<ex_rest_nonprintable_a> ::= <Client:req_rest_nonprintable> <Server:r350>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_rest_nonprintable_b> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_rest_nonprintable_b> ::= <Client:req_rest_nonprintable> <Server:rep_rest_nonprintable_b>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_rest_nonprintable_421> ::= <Client:req_rest_nonprintable> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: ABOR -> 225, 226 | 500, 501 (mandatory command, RFC 5797 2.4: no 502)
<rep_abor_x> ::= <r225> | <r226> | <r500> | <r501>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_abor_x> ::= <Client:req_abor> <Server:rep_abor_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_abor_421> ::= <Client:req_abor> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3 / RFC 854: IAC IP IAC DM ahead of ABOR
<rep_abor_ip_x> ::= <r225> | <r226> | <r500> | <r501>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_abor_ip_x> ::= <Client:req_abor_ip> <Server:rep_abor_ip_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_abor_ip_421> ::= <Client:req_abor_ip> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 1123 4.1.2.12: IP without SYNCH (violation)
<rep_abor_ip_nosynch_x> ::= <r225> | <r226> | <r500> | <r501> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_abor_ip_nosynch_x> ::= <Client:req_abor_ip_nosynch> <Server:rep_abor_ip_nosynch_x>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_abor_ip_nosynch_421> ::= <Client:req_abor_ip_nosynch> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: SYST -> 215 | 500, 501, 502 (RFC 5797 2.4: SYST is optional; RFC 1123 4.1.2.11: another code, e.g. 530, may be used)
<rep_syst_x> ::= <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_syst_x> ::= <Client:req_syst> <Server:rep_syst_x>  # RFC 959 4.1.3, 5.4
<ex_syst_421> ::= <Client:req_syst> <Server:r421>  # RFC 959 4.1.3, 5.4
<ex_syst_ok> ::= <Client:req_syst> <Server:r215_syst>  # RFC 959 4.1.3, 5.4
# RFC 959 5.4: STAT -> 211, 212, 213 | 450, 500, 501, 530 (mandatory command, RFC 5797 2.4, not file system dependent: no 502)
<rep_stat_x> ::= <r211> | <r212> | <r213> | <r450> | <r500> | <r501> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_stat_x> ::= <Client:req_stat> <Server:rep_stat_x>  # RFC 959 4.1.3, 5.4
<ex_stat_421> ::= <Client:req_stat> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 4.1.3 / RFC 854: IAC IP IAC DM ahead of STAT
<rep_stat_ip_x> ::= <r211> | <r212> | <r213> | <r450> | <r500> | <r501> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_stat_ip_x> ::= <Client:req_stat_ip> <Server:rep_stat_ip_x>  # RFC 959 4.1.3, 5.4
<ex_stat_ip_421> ::= <Client:req_stat_ip> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 5.4: HELP -> 211, 214 | 500, 501 (mandatory command, RFC 5797 2.4, not file system dependent: no 502; RFC 1123 4.1.2.11: 530 before login)
<rep_help_x> ::= <r211> | <r214> | <r500> | <r501> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_help_x> ::= <Client:req_help> <Server:rep_help_x>  # RFC 959 4.1.3, 5.4
<ex_help_421> ::= <Client:req_help> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 5.4: SITE -> 200, 202 | 500, 501, 530
<rep_site_x> ::= <r200> | <r202> | <r500> | <r501> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_site_x> ::= <Client:req_site> <Server:rep_site_x>  # RFC 959 4.1.3, 5.4
<ex_site_421> ::= <Client:req_site> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 5.4: NOOP -> 200 | 500 (RFC 1123 4.1.2.11: 530 before login)
<rep_noop_x> ::= <r200> | <r500> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_noop_x> ::= <Client:req_noop> <Server:rep_noop_x>  # RFC 959 4.1.3, 5.4
<ex_noop_421> ::= <Client:req_noop> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 854: lone CR in a command line (violation; the spec defines no reaction: every reply, also one that echoes the lone CR)
<ex_noop_bare_cr_x> ::= <Client:req_noop_bare_cr> <Server:rep_any_resp_cr>  # RFC 959 4.1.3, 5.4
<ex_noop_bare_cr_421> ::= <Client:req_noop_bare_cr> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 5.3: no action until the end of line; the command arrives in two messages (NOOP is mandatory: 200)
<ex_noop_split> ::= <Client:req_noop_head> <Client:req_noop_tail> <Server:r200>  # RFC 959 4.1.3, 5.4
<ex_noop_split_421> ::= <Client:req_noop_head> <Client:req_noop_tail> <Server:r421>  # RFC 959 4.1.3, 5.4
<ex_noop_split_pre> ::= <Client:req_noop_head_pre> <Client:req_noop_tail> <Server:rep_noop_split_pre>  # RFC 959 4.1.3, 5.4
<rep_noop_split_pre> ::= <r200> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_noop_head_pre> ::= <req_noop_head>  # RFC 959 4.1.3, 5.4
<ex_noop_split_pre_421> ::= <Client:req_noop_head_pre> <Client:req_noop_tail> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 959 4.1 / RFC 1123 4.1.2.12: a command line must end with the Telnet end-of-line CR LF; a line ended by a bare LF (violation): the spec defines no reaction,
# so every reply is accepted: a server that takes LF as the end answers at once (the lone CRLF that follows is an empty line), a server that waits answers the joined line
<req_noop_lf_head> ::= <kw_noop> '\n'  # RFC 959 4.1.3, 5.4
<req_noop_lf_tail> ::= <crlf>  # RFC 959 4.1.3, 5.4
<rep_noop_lf_a> ::= <r200> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<rep_noop_lf_b> ::= <r200> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_noop_lf> ::= <Client:req_noop_lf_head> <Server:rep_noop_lf_a>? <Client:req_noop_lf_tail> <Server:rep_noop_lf_b>?  # RFC 959 4.1.3, 5.4
<ex_noop_lf_421> ::= <Client:req_noop_lf_head> <Client:req_noop_lf_tail> <Server:r421>  # RFC 959 4.1.3, 5.4
# RFC 1123 4.1.2.12: Telnet option negotiation is refused with DONT/WONT
<ex_telnet_do> ::= <Client:req_telnet_do> <Server:telnet_do_answer>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
<ex_telnet_will> ::= <Client:req_telnet_will> <Server:telnet_will_answer>  # RFC 854; RFC 1123 4.1.2.12; RFC 959 5.3
# RFC 2389 4: OPTS -> 200 | 451, 501 (500, 502, 530)
<rep_opts_x> ::= <r200> | <r451> | <r501> | <r500> | <r502> | <r530> | <rep_opts_504>  # [PFB-FTP-T4] see README.md
<rep_opts_504> ::= <r504>  # [PFB-FTP-T4] see README.md
where forall <x> in <rep_opts_504>: tolerated("opts_reply_504")  # [PFB-FTP-T4] see README.md
<ex_opts_x> ::= <Client:req_opts> <Server:rep_opts_x>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_opts_421> ::= <Client:req_opts> <Server:r421>  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 2389 4 / RFC 3659 7.9: OPTS MLST -> 200 MLST OPTS facts | 451, 501 (500, 502, 530)
<ex_opts_mlst_a> ::= <Client:req_opts_mlst> <Server:r200_opts_mlst>  # RFC 2389 3, 4; RFC 3659 7.9
<rep_opts_mlst_b> ::= <r451> | <r501> | <r500> | <r502> | <r530> | <rep_opts_504>  # [PFB-FTP-T4] see README.md
<ex_opts_mlst_b> ::= <Client:req_opts_mlst> <Server:rep_opts_mlst_b>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_opts_mlst_421> ::= <Client:req_opts_mlst> <Server:r421>  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 3659 7.9: OPTS MLST with a space inside the fact list (violation, 501 in the example)
<rep_opts_space_x> ::= <r200> | <r451> | <r501> | <r500> | <r502> | <r530> | <rep_opts_504>  # [PFB-FTP-T4] see README.md
<ex_opts_space_x> ::= <Client:req_opts_space> <Server:rep_opts_space_x>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_opts_space_421> ::= <Client:req_opts_space> <Server:r421>  # RFC 2389 3, 4; RFC 3659 7.9
<req_opts_space> ::= <kw_opts> <sp> <opts_mlst_space> <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 2389 3.2: FEAT -> 211 feat-response | 500, 501, 502, 421, 530
<ex_feat> ::= <Client:req_feat> <Server:r211_feat>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_feat_err> ::= <Client:req_feat> <Server:rep_feat_err>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_feat_421> ::= <Client:req_feat> <Server:r421>  # RFC 2389 3, 4; RFC 3659 7.9
<rep_feat_err> ::= <r500> | <r501> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# RFC 2389 3.2: FEAT with parameters gets 501 (violation)
<rep_feat_arg_x> ::= <r501> | <r500> | <r502> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_feat_arg_x> ::= <Client:req_feat_arg> <Server:rep_feat_arg_x>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_feat_arg_421> ::= <Client:req_feat_arg> <Server:r421>  # RFC 2389 3, 4; RFC 3659 7.9
<ex_feat_arg_ok> ::= <Client:req_feat_arg> <Server:r211_feat>  # RFC 2389 3, 4; RFC 3659 7.9
# RFC 3659 3.1: MDTM -> 213 time-val | error-response (any 4yz/5yz)
<ex_mdtm_ok> ::= <Client:req_mdtm> <Server:r213_mdtm>  # RFC 3659 3, 4, 7
<ex_size_ok> ::= <Client:req_size> <Server:r213_size>  # RFC 3659 3, 4, 7
<ex_mlst_ok> ::= <Client:req_mlst> <Server:r250_mlst>  # RFC 3659 3, 4, 7
# RFC 3659 2.4 / 3.2: MDTM errors: any 4yz/5yz
<rep_mdtm_x> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mdtm_x> ::= <Client:req_mdtm> <Server:rep_mdtm_x>  # RFC 3659 3, 4, 7
<ex_mdtm_421> ::= <Client:req_mdtm> <Server:r421>  # RFC 3659 3, 4, 7
# RFC 3659 2.4 / 4.2: SIZE errors: any 4yz/5yz (550 is not a transfer ban)
<rep_size_x> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_size_x> ::= <Client:req_size> <Server:rep_size_x>  # RFC 3659 3, 4, 7
<ex_size_421> ::= <Client:req_size> <Server:r421>  # RFC 3659 3, 4, 7
# RFC 3659 7.2.1: MLST errors (501 invalid argument, 550, 553, 503, 504, 4yz)
<rep_mlst_x> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mlst_x> ::= <Client:req_mlst> <Server:rep_mlst_x>  # RFC 3659 3, 4, 7
<ex_mlst_421> ::= <Client:req_mlst> <Server:r421>  # RFC 3659 3, 4, 7
# RFC 2640 4.2: LANG -> 200 | 500, 501, 502, 504
<rep_lang_x> ::= <r200> | <r500> | <r501> | <r502> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_lang_x> ::= <Client:req_lang> <Server:rep_lang_x>  # RFC 2640 4
<ex_lang_421> ::= <Client:req_lang> <Server:r421>  # RFC 2640 4
# RFC 2640 4.1: LANG with a tag the FEAT LANG line advertises -> 200
<rep_lang_feat_x> ::= <r200> | <r500> | <r501> | <r502> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_lang_feat_x> ::= <Client:req_lang_feat> <Server:rep_lang_feat_x>  # RFC 2640 4
<ex_lang_feat_421> ::= <Client:req_lang_feat> <Server:r421>  # RFC 2640 4
# RFC 2640 4.1: LANG with an invalid tag (violation)
<rep_lang_bad_tag_x> ::= <r200> | <r500> | <r501> | <r502> | <r504> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_lang_bad_tag_x> ::= <Client:req_lang_bad_tag> <Server:rep_lang_bad_tag_x>  # RFC 2640 4
<ex_lang_bad_tag_421> ::= <Client:req_lang_bad_tag> <Server:r421>  # RFC 2640 4
# RFC 2228 3 / RFC 4217 4: AUTH TLS -> 234 | 334 | 502, 504, 534, 431 | 500, 501, 533
<ex_auth_tls_a> ::= <Client:req_auth_tls> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_tls_b> ::= <Client:req_auth_tls> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_tls_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_tls_c> ::= <Client:req_auth_tls> <Server:rep_auth_tls_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_tls_421> ::= <Client:req_auth_tls> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_auth_tls_u_x> ::= <r530> | <r503> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_tls_u_x> ::= <Client:req_auth_tls> <Server:rep_auth_tls_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 4217 17: AUTH TLS-C (the client MUST use TLS; acceptance is only a SHOULD of the server): every reply
<ex_auth_tls_c_a> ::= <Client:req_auth_tls_c> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_tls_c_b> ::= <Client:req_auth_tls_c> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_tls_c_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r530> | <r503> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_tls_c_c> ::= <Client:req_auth_tls_c> <Server:rep_auth_tls_c_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_tls_c_421> ::= <Client:req_auth_tls_c> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 / Appendix I, II: AUTH with another mechanism
<ex_auth_other_a> ::= <Client:req_auth_other> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_other_b> ::= <Client:req_auth_other> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_other_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_other_c> ::= <Client:req_auth_other> <Server:rep_auth_other_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_other_421> ::= <Client:req_auth_other> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_auth_other_u_x> ::= <r530> | <r503> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_other_u_x> ::= <Client:req_auth_other> <Server:rep_auth_other_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 Appendix II: AUTH KERBEROS_V4 -> 334 where Kerberos V4 is supported (shown by FEAT or an earlier 334)
<ex_auth_krb4_a> ::= <Client:req_auth_krb4> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_krb4_b> ::= <Client:req_auth_krb4> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_krb4_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r530> | <r503> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_krb4_c> ::= <Client:req_auth_krb4> <Server:rep_auth_krb4_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_krb4_421> ::= <Client:req_auth_krb4> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 Appendix I: AUTH GSSAPI -> 334 where GSSAPI is supported (shown by FEAT or an earlier 334)
<ex_auth_gssapi_a> ::= <Client:req_auth_gssapi> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_gssapi_b> ::= <Client:req_auth_gssapi> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_gssapi_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r530> | <r503> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_gssapi_c> ::= <Client:req_auth_gssapi> <Server:rep_auth_gssapi_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_gssapi_421> ::= <Client:req_auth_gssapi> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3: AUTH with an unregistered mechanism (violation)
<ex_auth_unreg_a> ::= <Client:req_auth_unregistered> <Server:r234>  # RFC 2228 3, 5; RFC 4217
<ex_auth_unreg_b> ::= <Client:req_auth_unregistered> <Server:r334>  # RFC 2228 3, 5; RFC 4217
<rep_auth_unreg_c> ::= <r500> | <r501> | <r502> | <r504> | <r534> | <r431> | <r533> | <r530> | <r503> | <r550> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r532> | <r535> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_auth_unreg_c> ::= <Client:req_auth_unregistered> <Server:rep_auth_unreg_c>  # RFC 2228 3, 5; RFC 4217
<ex_auth_unreg_421> ::= <Client:req_auth_unregistered> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 ADAT: 235 | 335 | 503, 501, 535 | 500, 502, 533 (a completed exchange ends the modeled session: protected commands follow)
<ex_adat_a> ::= <Client:req_adat> <Server:r235>  # RFC 2228 3, 5; RFC 4217
<ex_adat_b> ::= <Client:req_adat> <Server:r335>  # RFC 2228 3, 5; RFC 4217
<rep_adat_c> ::= <r503> | <r501> | <r535> | <r500> | <r502> | <r533> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r521> | <r532> | <r534> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_adat_c> ::= <Client:req_adat> <Server:rep_adat_c>  # RFC 2228 3, 5; RFC 4217
<ex_adat_421> ::= <Client:req_adat> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 / 9: ADAT with an argument that is no base 64 (violation, 501): every reply (any 4yz/5yz returns to the unauthenticated state, RFC 2228 9)
<rep_adat_invalid_x> ::= <r501> | <r500> | <r502> | <r503> | <r535> | <r533> | <r530> | <r504> | <r550> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r521> | <r532> | <r534> | <r536> | <r537> | <r551> | <r552> | <r553> | <r554> | <r555> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_adat_invalid_x> ::= <Client:req_adat_invalid> <Server:rep_adat_invalid_x>  # RFC 2228 3, 5; RFC 4217
<ex_adat_invalid_421> ::= <Client:req_adat_invalid> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_adat_u_x> ::= <r530> | <r504> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_adat_u_x> ::= <Client:req_adat> <Server:rep_adat_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 ADAT outside an AUTH exchange
<rep_adat_noauth_x> ::= <r503> | <r501> | <r535> | <r500> | <r502> | <r533>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_adat_noauth_x> ::= <Client:req_adat> <Server:rep_adat_noauth_x>  # RFC 2228 3, 5; RFC 4217
<ex_adat_noauth_421> ::= <Client:req_adat> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_adat_noauth_u_x> ::= <r530> | <r504> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_adat_noauth_u_x> ::= <Client:req_adat> <Server:rep_adat_noauth_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 8.1 / 9: ADAT, MIC, CONF, ENC with an argument that is no base 64 (violation, 501)
<rep_sec_base64_invalid_x> ::= <r500> | <r501> | <r502> | <r503> | <r533> | <r535> | <r537>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_sec_base64_invalid_x> ::= <Client:req_base64_invalid> <Server:rep_sec_base64_invalid_x>  # RFC 959 5.4
<ex_sec_base64_invalid_421> ::= <Client:req_base64_invalid> <Server:r421>  # RFC 959 5.4
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_sec_base64_invalid_u_x> ::= <r504> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_sec_base64_invalid_u_x> ::= <Client:req_base64_invalid> <Server:rep_sec_base64_invalid_u_x>  # RFC 959 5.4
# RFC 2228 3 PBSZ: 200 | 503 | 500, 501, 530 | 502, 533
<rep_pbsz_x> ::= <r200> | <r503> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_x> ::= <Client:req_pbsz> <Server:rep_pbsz_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_421> ::= <Client:req_pbsz> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_pbsz_u_x> ::= <r504> | <r550> | <r534> | <r535>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_u_x> ::= <Client:req_pbsz> <Server:rep_pbsz_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PBSZ: argument beyond 32 bits (violation)
<rep_pbsz_overflow_x> ::= <r200> | <r503> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_overflow_x> ::= <Client:req_pbsz_overflow> <Server:rep_pbsz_overflow_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_overflow_421> ::= <Client:req_pbsz_overflow> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_pbsz_overflow_u_x> ::= <r504> | <r550> | <r534> | <r535>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_overflow_u_x> ::= <Client:req_pbsz_overflow> <Server:rep_pbsz_overflow_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PBSZ: argument not a decimal integer (violation)
<rep_pbsz_nondecimal_x> ::= <r200> | <r503> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_nondecimal_x> ::= <Client:req_pbsz_nondecimal> <Server:rep_pbsz_nondecimal_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_nondecimal_421> ::= <Client:req_pbsz_nondecimal> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_pbsz_nondecimal_u_x> ::= <r504> | <r550> | <r534> | <r535>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_nondecimal_u_x> ::= <Client:req_pbsz_nondecimal> <Server:rep_pbsz_nondecimal_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PROT without a PBSZ 200 directly before (violation): once RFC 2228 support is shown only the documented codes (RFC 2228 8.2)
<rep_prot_x> ::= <r200> | <r504> | <r536> | <r503> | <r534> | <r431> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_x> ::= <Client:req_prot> <Server:rep_prot_x>  # RFC 2228 3, 5; RFC 4217
<ex_prot_421> ::= <Client:req_prot> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228 (PROT without a PBSZ 200 before)
<rep_prot_u_x> ::= <r202> | <r211> | <r212> | <r213> | <r214> | <r220> | <r221> | <r225> | <r226> | <r227> | <r229> | <r230> | <r232> | <r234> | <r235> | <r250> | <r257> | <r331> | <r332> | <r334> | <r335> | <r336> | <r350> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r522> | <r532> | <r535> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_u_x> ::= <Client:req_prot> <Server:rep_prot_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PROT S/E/P without a PBSZ 200 directly before (violation): 200 (the data channel is protected from here: encapsulation is another layer, TODO) | the documented codes
<ex_prot_protected_a> ::= <Client:req_prot_protected> <Server:r200>  # RFC 2228 3, 5; RFC 4217
<rep_prot_protected_b> ::= <r504> | <r536> | <r503> | <r534> | <r431> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_protected_b> ::= <Client:req_prot_protected> <Server:rep_prot_protected_b>  # RFC 2228 3, 5; RFC 4217
<ex_prot_protected_421> ::= <Client:req_prot_protected> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228 (PROT S/E/P without a PBSZ 200 before)
<rep_prot_protected_u_x> ::= <r202> | <r211> | <r212> | <r213> | <r214> | <r220> | <r221> | <r225> | <r226> | <r227> | <r229> | <r230> | <r232> | <r234> | <r235> | <r250> | <r257> | <r331> | <r332> | <r334> | <r335> | <r336> | <r350> | <r425> | <r426> | <r450> | <r451> | <r452> | <r521> | <r522> | <r532> | <r535> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_protected_u_x> ::= <Client:req_prot_protected> <Server:rep_prot_protected_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 8.1: PROT with a code outside C S E P (violation, 504)
<rep_prot_invalid_x> ::= <r200> | <r504> | <r536> | <r503> | <r534> | <r431> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_invalid_x> ::= <Client:req_prot_invalid> <Server:rep_prot_invalid_x>  # RFC 2228 3, 5; RFC 4217
<ex_prot_invalid_421> ::= <Client:req_prot_invalid> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_prot_invalid_u_x> ::= <r550> | <r535> | <r537>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_prot_invalid_u_x> ::= <Client:req_prot_invalid> <Server:rep_prot_invalid_u_x>  # RFC 2228 3, 5; RFC 4217
<req_pbsz_prot> ::= <req_pbsz>  # RFC 2228 3, 5; RFC 4217
<req_prot_after_pbsz> ::= <req_prot>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PBSZ ahead of PROT: refused
<rep_pbsz_prot_b_x> ::= <r503> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_prot_b_x> ::= <Client:req_pbsz_prot> <Server:rep_pbsz_prot_b_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_b_421> ::= <Client:req_pbsz_prot> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_pbsz_prot_u_x> ::= <r504> | <r550> | <r534> | <r535>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_prot_u_x> ::= <Client:req_pbsz_prot> <Server:rep_pbsz_prot_u_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_a> ::= <Client:req_pbsz_prot> <Server:r200> <Client:req_prot_after_pbsz> <Server:rep_prot_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_a421> ::= <Client:req_pbsz_prot> <Server:r200> <Client:req_prot_after_pbsz> <Server:r421>  # RFC 2228 3, 5; RFC 4217
<req_pbsz_prot_p> ::= <req_pbsz>  # RFC 2228 3, 5; RFC 4217
<req_prot_protected_after_pbsz> ::= <req_prot_protected>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 PBSZ ahead of PROT: refused
<rep_pbsz_prot_p_b_x> ::= <r503> | <r500> | <r501> | <r502> | <r533> | <r530>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_prot_p_b_x> ::= <Client:req_pbsz_prot_p> <Server:rep_pbsz_prot_p_b_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_p_b_421> ::= <Client:req_pbsz_prot_p> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_pbsz_prot_p_u_x> ::= <r504> | <r550> | <r534> | <r535>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_pbsz_prot_p_u_x> ::= <Client:req_pbsz_prot_p> <Server:rep_pbsz_prot_p_u_x>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_p_a> ::= <Client:req_pbsz_prot_p> <Server:r200> <Client:req_prot_protected_after_pbsz> <Server:r200>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_p_c> ::= <Client:req_pbsz_prot_p> <Server:r200> <Client:req_prot_protected_after_pbsz> <Server:rep_prot_protected_b>  # RFC 2228 3, 5; RFC 4217
<ex_pbsz_prot_p_a421> ::= <Client:req_pbsz_prot_p> <Server:r200> <Client:req_prot_protected_after_pbsz> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 CCC: 200 | 533 (unprotected) | 534 (not willing) | 500, 501, 502 | 503 (no security data exchange yet)
<rep_ccc_x> ::= <r200> | <r533> | <r534> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_ccc_x> ::= <Client:req_ccc> <Server:rep_ccc_x>  # RFC 2228 3, 5; RFC 4217
<ex_ccc_421> ::= <Client:req_ccc> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3: CCC takes no argument (violation)
<rep_ccc_arg_x> ::= <r200> | <r533> | <r534> | <r500> | <r501> | <r502> | <r503> | <r530> | <r504> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_ccc_arg_x> ::= <Client:req_ccc_arg> <Server:rep_ccc_arg_x>  # RFC 2228 3, 5; RFC 4217
<ex_ccc_arg_421> ::= <Client:req_ccc_arg> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_ccc_u_x> ::= <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_ccc_u_x> ::= <Client:req_ccc> <Server:rep_ccc_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 MIC: protected reply 63z | 535, 533 | 500, 501, 502 | 537 (mechanism does not support it) (503: no completed security data exchange)
<rep_mic_x> ::= <r631> | <r632> | <r633> | <r535> | <r533> | <r537> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mic_x> ::= <Client:req_mic> <Server:rep_mic_x>  # RFC 2228 3, 5; RFC 4217
<ex_mic_421> ::= <Client:req_mic> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_mic_u_x> ::= <r504> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mic_u_x> ::= <Client:req_mic> <Server:rep_mic_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 CONF: protected reply 63z | 535, 533 | 500, 501, 502 | 537 (mechanism does not support it) (503: no completed security data exchange)
<rep_conf_x> ::= <r631> | <r632> | <r633> | <r535> | <r533> | <r537> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_conf_x> ::= <Client:req_conf> <Server:rep_conf_x>  # RFC 2228 3, 5; RFC 4217
<ex_conf_421> ::= <Client:req_conf> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_conf_u_x> ::= <r504> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_conf_u_x> ::= <Client:req_conf> <Server:rep_conf_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 2228 3 ENC: protected reply 63z | 535, 533 | 500, 501, 502 | 537 (mechanism does not support it) (503: no completed security data exchange)
<rep_enc_x> ::= <r631> | <r632> | <r633> | <r535> | <r533> | <r537> | <r500> | <r501> | <r502> | <r503>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_enc_x> ::= <Client:req_enc> <Server:rep_enc_x>  # RFC 2228 3, 5; RFC 4217
<ex_enc_421> ::= <Client:req_enc> <Server:r421>  # RFC 2228 3, 5; RFC 4217
# RFC 1123 4.1.2.11: another code from an implementation without RFC 2228
<rep_enc_u_x> ::= <r504> | <r530> | <r550>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_enc_u_x> ::= <Client:req_enc> <Server:rep_enc_u_x>  # RFC 2228 3, 5; RFC 4217
# RFC 959 5.4: RETR -> 125, 150 (110) 226, 250, 425, 426, 451 | 450, 550 | 500, 501, 530; RFC 1123 4.1.3.4 555
<ex_retr_start> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_retr> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_wait> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_retr_err> ::= <r450> | <r550> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_retr_err> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_retr_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_retr_err>: rest_reply_ok(<e>, 'retr')
<ex_retr_421> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: RETR of a file that does not exist -> 550 (or the transfer, where the name exists after all)
<ex_retr_missing_start> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_retr> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_wait> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_retr_missing_err> ::= <r450> | <r550> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_retr_missing_err> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_retr_missing_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_retr_missing_err>: rest_reply_ok(<e>, 'retr_missing')
<ex_retr_missing_421> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: STOR -> 125, 150 (110) 226, 250, 425, 426, 451, 551, 552 | 532, 450, 452, 553 | 500, 501, 530
<ex_stor_start> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_wait> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stor_err> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_stor_err> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_stor_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stor_err>: rest_reply_ok(<e>, 'stor')
<ex_stor_421> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 4.1.3: STOR to an existing file replaces it (the 5.4 table of STOR: no 550)
<ex_stor_existing_start> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_wait> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stor_existing_err> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_stor_existing_err> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_stor_existing_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stor_existing_err>: rest_reply_ok(<e>, 'stor_existing')
<ex_stor_existing_421> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4 / RFC 1123 4.1.2.9: STOU -> 125|150 FILE: pppp ...
<ex_stou_start> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_wait> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stou_err> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_stou_err> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_stou_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stou_err>: rest_reply_ok(<e>, 'stou')
<ex_stou_421> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.3.1: STOU takes no argument (violation): 501 or the transfer
<ex_stou_arg_start> ::= <TimerControl:nd_timer_start> <Client:req_stou_arg> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_arg_wait> ::= <TimerControl:nd_timer_start> <Client:req_stou_arg> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stou_arg_err> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_stou_arg_err> ::= <TimerControl:nd_timer_start> <Client:req_stou_arg> <Server:rep_stou_arg_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stou_arg_err>: rest_reply_ok(<e>, 'stou_arg')
<ex_stou_arg_421> ::= <TimerControl:nd_timer_start> <Client:req_stou_arg> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: APPE -> 125, 150 ... | 532, 450, 550, 452, 553 | 500, 501, 502, 530
<ex_appe_start> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_wait> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<rep_appe_err> ::= <r532> | <r332> | <r450> | <r550> | <r452> | <r553> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555> | <rep_err_after_rest>  # [PFB-FTP-C1] see README.md
<ex_appe_err> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_appe_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_appe_err>: rest_reply_ok(<e>, 'appe')
<ex_appe_421> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: LIST -> 125, 150 226, 250, 425, 426, 451 | 450 | 500, 501, 502, 530
<ex_list_start> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:rep_start_down> <xfer_down_list> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_wait> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_list_err> ::= <r450> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_list_err> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:rep_list_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_list_err>: rest_reply_ok(<e>, 'list')
<ex_list_421> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 959 5.4: NLST -> 125, 150 ... | 450 | 500, 501, 502, 530
<ex_nlst_start> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:rep_start_down> <xfer_down_nlst> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_wait> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_nlst_err> ::= <r450> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_nlst_err> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:rep_nlst_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_nlst_err>: rest_reply_ok(<e>, 'nlst')
<ex_nlst_421> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
# RFC 3659 7.1, 7.2.1: MLSD -> 150 ... 226 | 501 | 550, 553, 503, 504, 4yz
<ex_mlsd_start> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:rep_start_down> <xfer_down_mlsd> <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
<ex_mlsd_wait> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 3659 3, 4, 7
<rep_mlsd_err> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<ex_mlsd_err> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:rep_mlsd_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
where forall <e> in <ex_mlsd_err>: rest_reply_ok(<e>, 'mlsd')
<ex_mlsd_421> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:r421>  # RFC 3659 3, 4, 7
<rep_retr_nodata> ::= <r450> | <r550> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_retr_nodata> ::= <req_retr>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_retr_nodata>: rest_reply_ok(<e>, 'retr')
<ex_retr_nodata> ::= <TimerControl:nd_timer_start> <Client:req_retr_nodata> <Server:rep_retr_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_retr_nodata> <Server:rep_start_down> <xfer_down_retr> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_retr_nodata> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_retr_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_retr_missing_nodata> ::= <r450> | <r550> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_retr_missing_nodata> ::= <req_retr_missing>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_retr_missing_nodata>: rest_reply_ok(<e>, 'retr_missing')
<ex_retr_missing_nodata> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing_nodata> <Server:rep_retr_missing_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing_nodata> <Server:rep_start_down> <xfer_down_retr> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing_nodata> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_list_nodata> ::= <r450> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_list_nodata> ::= <req_list>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_list_nodata>: rest_reply_ok(<e>, 'list')
<ex_list_nodata> ::= <TimerControl:nd_timer_start> <Client:req_list_nodata> <Server:rep_list_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_list_nodata> <Server:rep_start_down> <xfer_down_list> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_list_nodata> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_list_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stor_nodata> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_stor_nodata> ::= <req_stor>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stor_nodata>: rest_reply_ok(<e>, 'stor')
<ex_stor_nodata> ::= <TimerControl:nd_timer_start> <Client:req_stor_nodata> <Server:rep_stor_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_stor_nodata> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_stor_nodata> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_stor_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_stou_nodata> ::= <r532> | <r332> | <r450> | <r452> | <r553> | <r500> | <r501> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_stou_nodata> ::= <req_stou>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stou_nodata>: rest_reply_ok(<e>, 'stou')
<ex_stou_nodata> ::= <TimerControl:nd_timer_start> <Client:req_stou_nodata> <Server:rep_stou_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_stou_nodata> <Server:rep_start_stou> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_stou_nodata> <Server:rep_start_stou> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_stou_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_appe_nodata> ::= <r532> | <r332> | <r450> | <r550> | <r452> | <r553> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r551> | <r552> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_appe_nodata> ::= <req_appe>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_appe_nodata>: rest_reply_ok(<e>, 'appe')
<ex_appe_nodata> ::= <TimerControl:nd_timer_start> <Client:req_appe_nodata> <Server:rep_appe_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_appe_nodata> <Server:rep_start_down> <xfer_up> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_appe_nodata> <Server:rep_start_down> ( <ClientData:ServerData:data_upload> <SocketControlClient:close_data> )? <TimerEvent:nd_timer_expired> <Server:rep_final_stor>?  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_appe_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_nlst_nodata> ::= <r450> | <r500> | <r501> | <r502> | <r530> | <r425> | <r426> | <r451> | <r534> | <r535> | <r521> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_nlst_nodata> ::= <req_nlst>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_nlst_nodata>: rest_reply_ok(<e>, 'nlst')
<ex_nlst_nodata> ::= <TimerControl:nd_timer_start> <Client:req_nlst_nodata> <Server:rep_nlst_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_nlst_nodata> <Server:rep_start_down> <xfer_down_nlst> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_nlst_nodata> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_nlst_nodata> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<rep_mlsd_nodata> ::= <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555> | <rerr_other> | <r522>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<req_mlsd_nodata> ::= <req_mlsd>  # RFC 3659 3, 4, 7
where forall <e> in <ex_mlsd_nodata>: rest_reply_ok(<e>, 'mlsd')
<ex_mlsd_nodata> ::= <TimerControl:nd_timer_start> <Client:req_mlsd_nodata> <Server:rep_mlsd_nodata> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
<ex_mlsd_nodata_start> ::= <TimerControl:nd_timer_start> <Client:req_mlsd_nodata> <Server:rep_start_down> <xfer_down_mlsd> <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
<ex_mlsd_nodata_wait> ::= <TimerControl:nd_timer_start> <Client:req_mlsd_nodata> <Server:rep_start_down> <TimerEvent:nd_timer_expired>  # RFC 3659 3, 4, 7
<ex_mlsd_nodata_421> ::= <TimerControl:nd_timer_start> <Client:req_mlsd_nodata> <Server:r421>  # RFC 3659 3, 4, 7
<xfer_down_b> ::= <xfer_markers> <ServerData:ClientData:data_b>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_b>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_b> ::= <xfer_markers> ( <ClientData:ServerData:data_b> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_c> ::= <xfer_markers> <ServerData:ClientData:data_c>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_c>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_c> ::= <xfer_markers> ( <ClientData:ServerData:data_c> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_r> ::= <xfer_markers> <ServerData:ClientData:data_r>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_r>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_r> ::= <xfer_markers> ( <ClientData:ServerData:data_r> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_p> ::= <xfer_markers> <ServerData:ClientData:data_p>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_p>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_p> ::= <xfer_markers> ( <ClientData:ServerData:data_p> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_bp> ::= <xfer_markers> <ServerData:ClientData:data_bp>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_bp>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_bp> ::= <xfer_markers> ( <ClientData:ServerData:data_bp_up> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_down_cp> ::= <xfer_markers> <ServerData:ClientData:data_cp>? ( <xfer_close_srv> <Server:rep_final_ok> | <Server:rep_final_ok> <ServerData:ClientData:data_cp>? <xfer_close_srv> | <xfer_close_srv>? <Server:rep_final_fail> )  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<xfer_up_cp> ::= <xfer_markers> ( <ClientData:ServerData:data_cp_up> <SocketControlClient:close_data> )? <Server:rep_final_stor>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<rep_final_bad> ::= <r226> | <r250> | <r425> | <r426> | <r451> | <r551> | <r552> | <r500> | <r501> | <r504>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<req_stor_bad> ::= <req_stor>  # RFC 959 4.1.3, Appendix II, 5.4
<xfer_up_bad_b> ::= <xfer_markers> ( <ClientData:ServerData:data_b_bad> <SocketControlClient:close_data> )? <Server:rep_final_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<ex_stor_bad_start_b> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_start_down> <xfer_up_bad_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<xfer_up_bad_c> ::= <xfer_markers> ( <ClientData:ServerData:data_c_bad> <SocketControlClient:close_data> )? <Server:rep_final_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<ex_stor_bad_start_c> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_start_down> <xfer_up_bad_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<xfer_up_bad_p> ::= <xfer_markers> ( <ClientData:ServerData:data_p_bad> <SocketControlClient:close_data> )? <Server:rep_final_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<ex_stor_bad_start_p> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_start_down> <xfer_up_bad_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<xfer_up_bad_bp> ::= <xfer_markers> ( <ClientData:ServerData:data_bp_bad> <SocketControlClient:close_data> )? <Server:rep_final_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<ex_stor_bad_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_start_down> <xfer_up_bad_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<xfer_up_bad_cp> ::= <xfer_markers> ( <ClientData:ServerData:data_cp_bad> <SocketControlClient:close_data> )? <Server:rep_final_bad>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<ex_stor_bad_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_start_down> <xfer_up_bad_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_bad_err> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:rep_stor_err> <xfer_close_srv>? <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
where forall <e> in <ex_stor_bad_err>: rest_reply_ok(<e>, 'stor')
<ex_stor_bad_421> ::= <TimerControl:nd_timer_start> <Client:req_stor_bad> <Server:r421>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_start_b> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_b> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_b> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_b> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_b> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_b> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_start_b> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:rep_start_down> <xfer_down_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_start_b> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:rep_start_down> <xfer_down_b> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_mlsd_start_b> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:rep_start_down> <xfer_down_b> <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
<ex_retr_start_c> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_c> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_c> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_c> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_c> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_c> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_list_start_c> ::= <TimerControl:nd_timer_start> <Client:req_list> <Server:rep_start_down> <xfer_down_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_nlst_start_c> ::= <TimerControl:nd_timer_start> <Client:req_nlst> <Server:rep_start_down> <xfer_down_c> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_mlsd_start_c> ::= <TimerControl:nd_timer_start> <Client:req_mlsd> <Server:rep_start_down> <xfer_down_c> <TimerControl:nd_timer_cancel>  # RFC 3659 3, 4, 7
<ex_retr_start_r> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_r> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_r> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_r> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_r> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_r> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_r> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_start_p> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_p> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_p> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_p> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_p> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_p> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_p> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_bp> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_bp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_retr> <Server:rep_start_down> <xfer_down_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_retr_missing_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_retr_missing> <Server:rep_start_down> <xfer_down_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_stor> <Server:rep_start_down> <xfer_up_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stor_existing_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_stor_existing> <Server:rep_start_down> <xfer_up_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_stou_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_stou> <Server:rep_start_stou> <xfer_up_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
<ex_appe_start_cp> ::= <TimerControl:nd_timer_start> <Client:req_appe> <Server:rep_start_down> <xfer_up_cp> <TimerControl:nd_timer_cancel>  # RFC 959 4.1.3, Appendix II, 5.4
# ============================== STATES ======================================================================
# RFC 959 4.1.1: not logged in (awaiting USER, also after REIN or a failed login)
# RFC 959 4.2.1: awaiting PASS (331), awaiting ACCT (332), logged in idle, RNFR pending (350), REST pending (350),
# data connection prepared (PORT/PASV/EPSV/EPRT), after EPSV ALL (RFC 2428 3), awaiting security data (RFC 2228 9).
# state user: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_user> ::= (
    <ev_data_closed> |
    <ex_user_valid_d> |
    <ex_user_wrong_d> |
    <ex_pass_noseq_c> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_unauth_x> |
    <ex_unauth_m_x> |
    <ex_unauth_port_x> |
    <ex_unauth_pasv_x> |
    <ex_unauth_param_x> |
    <ex_quit_b> |
    <ex_rein_a> |
    <ex_rein_b> |
    <ex_rein_120> |
    <ex_syst_x> |
    <ex_syst_ok> |
    <ex_stat_x> |
    <ex_stat_ip_x> |
    <ex_help_x> |
    <ex_noop_x> |
    <ex_noop_bare_cr_x> |
    <ex_noop_split_pre> |
    <ex_noop_lf> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_opts_x> |
    <ex_opts_mlst_a> |
    <ex_opts_mlst_b> |
    <ex_opts_space_x> |
    <ex_feat> |
    <ex_feat_err> |
    <ex_feat_arg_x> |
    <ex_feat_arg_ok> |
    <ex_lang_x> |
    <ex_lang_feat_x> |
    <ex_lang_bad_tag_x> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_auth_tls_c_c> |
    <ex_auth_other_c> |
    <ex_auth_other_u_x> |
    <ex_auth_krb4_c> |
    <ex_auth_gssapi_c> |
    <ex_auth_unreg_c> |
    <ex_adat_noauth_x> |
    <ex_adat_noauth_u_x> |
    <ex_sec_base64_invalid_x> |
    <ex_sec_base64_invalid_u_x> |
    <ex_pbsz_x> |
    <ex_pbsz_u_x> |
    <ex_pbsz_overflow_x> |
    <ex_pbsz_overflow_u_x> |
    <ex_pbsz_nondecimal_x> |
    <ex_pbsz_nondecimal_u_x> |
    <ex_prot_x> |
    <ex_prot_u_x> |
    <ex_prot_protected_b> |
    <ex_prot_protected_u_x> |
    <ex_prot_invalid_x> |
    <ex_prot_invalid_u_x> |
    <ex_pbsz_prot_b_x> |
    <ex_pbsz_prot_u_x> |
    <ex_pbsz_prot_a> |
    <ex_pbsz_prot_p_b_x> |
    <ex_pbsz_prot_p_u_x> |
    <ex_pbsz_prot_p_c> |
    <ex_ccc_x> |
    <ex_ccc_arg_x> |
    <ex_ccc_u_x> |
    <ex_mic_x> |
    <ex_mic_u_x> |
    <ex_conf_x> |
    <ex_conf_u_x> |
    <ex_enc_x> |
    <ex_enc_u_x>
)
<closing_user> ::= (
    <ex_user_valid_421> |
    <ex_user_wrong_421> |
    <ex_pass_noseq_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_unauth_421> |
    <ex_unauth_m_421> |
    <ex_unauth_port_421> |
    <ex_unauth_pasv_421> |
    <ex_unauth_param_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_syst_421> |
    <ex_stat_421> |
    <ex_stat_ip_421> |
    <ex_help_421> |
    <ex_noop_421> |
    <ex_noop_bare_cr_421> |
    <ex_noop_split_pre_421> |
    <ex_noop_lf_421> |
    <ex_opts_421> |
    <ex_opts_mlst_421> |
    <ex_opts_space_421> |
    <ex_feat_421> |
    <ex_feat_arg_421> |
    <ex_lang_421> |
    <ex_lang_feat_421> |
    <ex_lang_bad_tag_421> |
    <ex_auth_tls_421> |
    <ex_auth_tls_c_421> |
    <ex_auth_other_421> |
    <ex_auth_krb4_421> |
    <ex_auth_gssapi_421> |
    <ex_auth_unreg_421> |
    <ex_adat_noauth_421> |
    <ex_sec_base64_invalid_421> |
    <ex_pbsz_421> |
    <ex_pbsz_overflow_421> |
    <ex_pbsz_nondecimal_421> |
    <ex_prot_421> |
    <ex_prot_protected_421> |
    <ex_prot_invalid_421> |
    <ex_pbsz_prot_b_421> |
    <ex_pbsz_prot_a421> |
    <ex_pbsz_prot_p_b_421> |
    <ex_pbsz_prot_p_a421> |
    <ex_ccc_421> |
    <ex_ccc_arg_421> |
    <ex_mic_421> |
    <ex_conf_421> |
    <ex_enc_421>
)
<state_user> ::= (
    <idle_user> <state_user> |
    <closing_user> <state_closed> |
    <ex_user_valid_a> <state_pass> |
    <ex_user_valid_b> <state_main> |
    <ex_user_valid_c> <state_acct> |
    <ex_user_wrong_a> <state_pass> |
    <ex_user_wrong_b> <state_main> |
    <ex_user_wrong_c> <state_acct> |
    <ex_pass_noseq_a> <state_main> |
    <ex_pass_noseq_b> <state_acct> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_b> <state_auth> |
    <ex_auth_tls_c_a> <state_tls> |
    <ex_auth_tls_c_b> <state_auth> |
    <ex_auth_other_a> <state_tls> |
    <ex_auth_other_b> <state_auth> |
    <ex_auth_krb4_a> <state_tls> |
    <ex_auth_krb4_b> <state_auth> |
    <ex_auth_gssapi_a> <state_tls> |
    <ex_auth_gssapi_b> <state_auth> |
    <ex_auth_unreg_a> <state_tls> |
    <ex_auth_unreg_b> <state_auth> |
    <ex_prot_protected_a> <state_unmodeled_data> |
    <ex_pbsz_prot_p_a> <state_unmodeled_data>
)
# state pass: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_pass> ::= (
    <ev_data_closed> |
    <ex_user_valid_again_a> |
    <ex_user_valid_again_d> |
    <ex_user_wrong_again_a> |
    <ex_user_wrong_again_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_unauth_x> |
    <ex_unauth_m_x> |
    <ex_unauth_port_x> |
    <ex_unauth_pasv_x> |
    <ex_unauth_param_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_syst_x> |
    <ex_syst_ok> |
    <ex_stat_x> |
    <ex_stat_ip_x> |
    <ex_help_x> |
    <ex_noop_x> |
    <ex_noop_bare_cr_x> |
    <ex_noop_split_pre> |
    <ex_noop_lf> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_opts_x> |
    <ex_opts_mlst_a> |
    <ex_opts_mlst_b> |
    <ex_opts_space_x> |
    <ex_feat> |
    <ex_feat_err> |
    <ex_feat_arg_x> |
    <ex_feat_arg_ok> |
    <ex_lang_x> |
    <ex_lang_feat_x> |
    <ex_lang_bad_tag_x> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_auth_tls_c_c> |
    <ex_auth_other_c> |
    <ex_auth_other_u_x> |
    <ex_auth_krb4_c> |
    <ex_auth_gssapi_c> |
    <ex_auth_unreg_c> |
    <ex_adat_noauth_x> |
    <ex_adat_noauth_u_x> |
    <ex_sec_base64_invalid_x> |
    <ex_sec_base64_invalid_u_x> |
    <ex_pbsz_x> |
    <ex_pbsz_u_x> |
    <ex_pbsz_overflow_x> |
    <ex_pbsz_overflow_u_x> |
    <ex_pbsz_nondecimal_x> |
    <ex_pbsz_nondecimal_u_x> |
    <ex_prot_x> |
    <ex_prot_u_x> |
    <ex_prot_protected_b> |
    <ex_prot_protected_u_x> |
    <ex_prot_invalid_x> |
    <ex_prot_invalid_u_x> |
    <ex_ccc_x> |
    <ex_ccc_arg_x> |
    <ex_ccc_u_x> |
    <ex_mic_x> |
    <ex_mic_u_x> |
    <ex_conf_x> |
    <ex_conf_u_x> |
    <ex_enc_x> |
    <ex_enc_u_x>
)
<closing_pass> ::= (
    <ex_user_valid_again_421> |
    <ex_user_wrong_again_421> |
    <ex_pass_valid_421> |
    <ex_pass_wrong_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_unauth_421> |
    <ex_unauth_m_421> |
    <ex_unauth_port_421> |
    <ex_unauth_pasv_421> |
    <ex_unauth_param_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_syst_421> |
    <ex_stat_421> |
    <ex_stat_ip_421> |
    <ex_help_421> |
    <ex_noop_421> |
    <ex_noop_bare_cr_421> |
    <ex_noop_split_pre_421> |
    <ex_noop_lf_421> |
    <ex_opts_421> |
    <ex_opts_mlst_421> |
    <ex_opts_space_421> |
    <ex_feat_421> |
    <ex_feat_arg_421> |
    <ex_lang_421> |
    <ex_lang_feat_421> |
    <ex_lang_bad_tag_421> |
    <ex_auth_tls_421> |
    <ex_auth_tls_c_421> |
    <ex_auth_other_421> |
    <ex_auth_krb4_421> |
    <ex_auth_gssapi_421> |
    <ex_auth_unreg_421> |
    <ex_adat_noauth_421> |
    <ex_sec_base64_invalid_421> |
    <ex_pbsz_421> |
    <ex_pbsz_overflow_421> |
    <ex_pbsz_nondecimal_421> |
    <ex_prot_421> |
    <ex_prot_protected_421> |
    <ex_prot_invalid_421> |
    <ex_ccc_421> |
    <ex_ccc_arg_421> |
    <ex_mic_421> |
    <ex_conf_421> |
    <ex_enc_421>
)
<state_pass> ::= (
    <idle_pass> <state_pass> |
    <closing_pass> <state_closed> |
    <ex_user_valid_again_b> <state_main> |
    <ex_user_valid_again_c> <state_acct> |
    <ex_user_wrong_again_b> <state_main> |
    <ex_user_wrong_again_c> <state_acct> |
    <ex_pass_valid_a> <state_main> |
    <ex_pass_valid_b> <state_acct> |
    <ex_pass_valid_c> <state_user> |
    <ex_pass_wrong_a> <state_main> |
    <ex_pass_wrong_b> <state_acct> |
    <ex_pass_wrong_c> <state_user> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_b> <state_auth> |
    <ex_auth_tls_c_a> <state_tls> |
    <ex_auth_tls_c_b> <state_auth> |
    <ex_auth_other_a> <state_tls> |
    <ex_auth_other_b> <state_auth> |
    <ex_auth_krb4_a> <state_tls> |
    <ex_auth_krb4_b> <state_auth> |
    <ex_auth_gssapi_a> <state_tls> |
    <ex_auth_gssapi_b> <state_auth> |
    <ex_auth_unreg_a> <state_tls> |
    <ex_auth_unreg_b> <state_auth> |
    <ex_prot_protected_a> <state_unmodeled_data>
)
# state acct: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_acct> ::= (
    <ev_data_closed> |
    <ex_user_valid_again_c> |
    <ex_user_valid_again_d> |
    <ex_user_wrong_again_c> |
    <ex_user_wrong_again_d> |
    <ex_unauth_x> |
    <ex_unauth_m_x> |
    <ex_unauth_port_x> |
    <ex_unauth_pasv_x> |
    <ex_unauth_param_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_syst_x> |
    <ex_syst_ok> |
    <ex_stat_x> |
    <ex_stat_ip_x> |
    <ex_help_x> |
    <ex_noop_x> |
    <ex_noop_bare_cr_x> |
    <ex_noop_split_pre> |
    <ex_noop_lf> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_opts_x> |
    <ex_opts_mlst_a> |
    <ex_opts_mlst_b> |
    <ex_opts_space_x> |
    <ex_feat> |
    <ex_feat_err> |
    <ex_feat_arg_x> |
    <ex_feat_arg_ok> |
    <ex_lang_x> |
    <ex_lang_feat_x> |
    <ex_lang_bad_tag_x> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_auth_tls_c_c> |
    <ex_auth_other_c> |
    <ex_auth_other_u_x> |
    <ex_auth_krb4_c> |
    <ex_auth_gssapi_c> |
    <ex_auth_unreg_c> |
    <ex_adat_noauth_x> |
    <ex_adat_noauth_u_x> |
    <ex_sec_base64_invalid_x> |
    <ex_sec_base64_invalid_u_x> |
    <ex_pbsz_x> |
    <ex_pbsz_u_x> |
    <ex_pbsz_overflow_x> |
    <ex_pbsz_overflow_u_x> |
    <ex_pbsz_nondecimal_x> |
    <ex_pbsz_nondecimal_u_x> |
    <ex_prot_x> |
    <ex_prot_u_x> |
    <ex_prot_protected_b> |
    <ex_prot_protected_u_x> |
    <ex_prot_invalid_x> |
    <ex_prot_invalid_u_x> |
    <ex_ccc_x> |
    <ex_ccc_arg_x> |
    <ex_ccc_u_x> |
    <ex_mic_x> |
    <ex_mic_u_x> |
    <ex_conf_x> |
    <ex_conf_u_x> |
    <ex_enc_x> |
    <ex_enc_u_x>
)
<closing_acct> ::= (
    <ex_user_valid_again_421> |
    <ex_user_wrong_again_421> |
    <ex_acct_valid_421> |
    <ex_acct_wrong_421> |
    <ex_unauth_421> |
    <ex_unauth_m_421> |
    <ex_unauth_port_421> |
    <ex_unauth_pasv_421> |
    <ex_unauth_param_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_syst_421> |
    <ex_stat_421> |
    <ex_stat_ip_421> |
    <ex_help_421> |
    <ex_noop_421> |
    <ex_noop_bare_cr_421> |
    <ex_noop_split_pre_421> |
    <ex_noop_lf_421> |
    <ex_opts_421> |
    <ex_opts_mlst_421> |
    <ex_opts_space_421> |
    <ex_feat_421> |
    <ex_feat_arg_421> |
    <ex_lang_421> |
    <ex_lang_feat_421> |
    <ex_lang_bad_tag_421> |
    <ex_auth_tls_421> |
    <ex_auth_tls_c_421> |
    <ex_auth_other_421> |
    <ex_auth_krb4_421> |
    <ex_auth_gssapi_421> |
    <ex_auth_unreg_421> |
    <ex_adat_noauth_421> |
    <ex_sec_base64_invalid_421> |
    <ex_pbsz_421> |
    <ex_pbsz_overflow_421> |
    <ex_pbsz_nondecimal_421> |
    <ex_prot_421> |
    <ex_prot_protected_421> |
    <ex_prot_invalid_421> |
    <ex_ccc_421> |
    <ex_ccc_arg_421> |
    <ex_mic_421> |
    <ex_conf_421> |
    <ex_enc_421>
)
<state_acct> ::= (
    <idle_acct> <state_acct> |
    <closing_acct> <state_closed> |
    <ex_user_valid_again_a> <state_pass> |
    <ex_user_valid_again_b> <state_main> |
    <ex_user_wrong_again_a> <state_pass> |
    <ex_user_wrong_again_b> <state_main> |
    <ex_acct_valid_a> <state_main> |
    <ex_acct_valid_b> <state_user> |
    <ex_acct_wrong_a> <state_main> |
    <ex_acct_wrong_b> <state_user> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_b> <state_auth> |
    <ex_auth_tls_c_a> <state_tls> |
    <ex_auth_tls_c_b> <state_auth> |
    <ex_auth_other_a> <state_tls> |
    <ex_auth_other_b> <state_auth> |
    <ex_auth_krb4_a> <state_tls> |
    <ex_auth_krb4_b> <state_auth> |
    <ex_auth_gssapi_a> <state_tls> |
    <ex_auth_gssapi_b> <state_auth> |
    <ex_auth_unreg_a> <state_tls> |
    <ex_auth_unreg_b> <state_auth> |
    <ex_prot_protected_a> <state_unmodeled_data>
)
# state main: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_main> ::= (
    <ex_user_valid_relog_b> |
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_b> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_cwd_x> |
    <ex_cwd_special_x> |
    <ex_cwd_cr_lf_x> |
    <ex_cwd_sp_x> |
    <ex_cwd_iac_lone_x> |
    <ex_cwd_cr_bare_x> |
    <ex_cdup_x> |
    <ex_smnt_x> |
    <ex_mkd_x> |
    <ex_mkd_existing_x> |
    <ex_rmd_x> |
    <ex_pwd_x> |
    <ex_pwd_arg_x> |
    <ex_xcup_x> |
    <ex_xcwd_x> |
    <ex_xmkd_x> |
    <ex_xpwd_x> |
    <ex_xrmd_x> |
    <ex_dele_x> |
    <ex_rnfr_b> |
    <ex_rnto_noseq_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_type_optional_x> |
    <ex_type_invalid_x> |
    <ex_type_l_nosize_x> |
    <ex_type_l_nonnumeric_x> |
    <ex_stru_file_x> |
    <ex_stru_invalid_x> |
    <ex_mode_stream_x> |
    <ex_mode_invalid_x> |
    <ex_allo_x> |
    <ex_allo_nonnumeric_x> |
    <ex_allo_bad_record_x> |
    <ex_noarg_x> |
    <ex_noarg_rs_x> |
    <ex_noarg_m_x> |
    <ex_port_b> |
    <ex_port_range_b> |
    <ex_pasv_arg_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_eprt_v4_delim_b> |
    <ex_eprt_v6_delim_b> |
    <ex_eprt_af_x> |
    <ex_eprt_af_y> |
    <ex_eprt_incomplete_b> |
    <ex_eprt_malformed_x> |
    <ex_epsv_b> |
    <ex_epsv_unsupported_x> |
    <ex_epsv_unsupported_y> |
    <ex_epsv_all_a> |
    <ex_epsv_all_b> |
    <ex_rest_b> |
    <ex_rest_nondigit_b> |
    <ex_rest_space_b> |
    <ex_rest_nonprintable_b> |
    <ex_abor_x> |
    <ex_abor_ip_x> |
    <ex_abor_ip_nosynch_x> |
    <ex_syst_x> |
    <ex_syst_ok> |
    <ex_stat_x> |
    <ex_stat_ip_x> |
    <ex_help_x> |
    <ex_site_x> |
    <ex_noop_x> |
    <ex_noop_bare_cr_x> |
    <ex_noop_split> |
    <ex_noop_lf> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_opts_x> |
    <ex_opts_mlst_a> |
    <ex_opts_mlst_b> |
    <ex_opts_space_x> |
    <ex_feat> |
    <ex_feat_err> |
    <ex_feat_arg_x> |
    <ex_feat_arg_ok> |
    <ex_mdtm_ok> |
    <ex_size_ok> |
    <ex_mlst_ok> |
    <ex_mdtm_x> |
    <ex_size_x> |
    <ex_mlst_x> |
    <ex_lang_x> |
    <ex_lang_feat_x> |
    <ex_lang_bad_tag_x> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_auth_tls_c_c> |
    <ex_auth_other_c> |
    <ex_auth_other_u_x> |
    <ex_auth_krb4_c> |
    <ex_auth_gssapi_c> |
    <ex_auth_unreg_c> |
    <ex_adat_noauth_x> |
    <ex_adat_noauth_u_x> |
    <ex_sec_base64_invalid_x> |
    <ex_sec_base64_invalid_u_x> |
    <ex_pbsz_x> |
    <ex_pbsz_u_x> |
    <ex_pbsz_overflow_x> |
    <ex_pbsz_overflow_u_x> |
    <ex_pbsz_nondecimal_x> |
    <ex_pbsz_nondecimal_u_x> |
    <ex_prot_x> |
    <ex_prot_u_x> |
    <ex_prot_protected_b> |
    <ex_prot_protected_u_x> |
    <ex_prot_invalid_x> |
    <ex_prot_invalid_u_x> |
    <ex_pbsz_prot_b_x> |
    <ex_pbsz_prot_u_x> |
    <ex_pbsz_prot_a> |
    <ex_pbsz_prot_p_b_x> |
    <ex_pbsz_prot_p_u_x> |
    <ex_pbsz_prot_p_c> |
    <ex_ccc_x> |
    <ex_ccc_arg_x> |
    <ex_ccc_u_x> |
    <ex_mic_x> |
    <ex_mic_u_x> |
    <ex_conf_x> |
    <ex_conf_u_x> |
    <ex_enc_x> |
    <ex_enc_u_x> |
    <ex_retr_nodata> |
    <ex_retr_nodata_start> |
    <ex_retr_missing_nodata> |
    <ex_retr_missing_nodata_start> |
    <ex_list_nodata> |
    <ex_list_nodata_start> |
    <ex_stor_nodata> |
    <ex_stor_nodata_start> |
    <ex_stou_nodata> |
    <ex_stou_nodata_start> |
    <ex_appe_nodata> |
    <ex_appe_nodata_start> |
    <ex_nlst_nodata> |
    <ex_nlst_nodata_start> |
    <ex_mlsd_nodata> |
    <ex_mlsd_nodata_start> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_b>
)
<closing_main> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_cwd_421> |
    <ex_cwd_special_421> |
    <ex_cwd_cr_lf_421> |
    <ex_cwd_sp_421> |
    <ex_cwd_iac_lone_421> |
    <ex_cwd_cr_bare_421> |
    <ex_cdup_421> |
    <ex_smnt_421> |
    <ex_mkd_421> |
    <ex_mkd_existing_421> |
    <ex_rmd_421> |
    <ex_pwd_421> |
    <ex_pwd_arg_421> |
    <ex_xcup_421> |
    <ex_xcwd_421> |
    <ex_xmkd_421> |
    <ex_xpwd_421> |
    <ex_xrmd_421> |
    <ex_dele_421> |
    <ex_rnfr_421> |
    <ex_rnto_noseq_421> |
    <ex_type_mandatory_421> |
    <ex_type_ebcdic_421> |
    <ex_type_optional_421> |
    <ex_type_invalid_421> |
    <ex_type_l_nosize_421> |
    <ex_type_l_nonnumeric_421> |
    <ex_stru_file_421> |
    <ex_stru_invalid_421> |
    <ex_mode_stream_421> |
    <ex_mode_invalid_421> |
    <ex_allo_421> |
    <ex_allo_nonnumeric_421> |
    <ex_allo_bad_record_421> |
    <ex_noarg_421> |
    <ex_noarg_rs_421> |
    <ex_noarg_m_421> |
    <ex_port_421> |
    <ex_port_range_421> |
    <ex_pasv_arg_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_eprt_v4_delim_421> |
    <ex_eprt_v6_delim_421> |
    <ex_eprt_af_421> |
    <ex_eprt_incomplete_421> |
    <ex_eprt_malformed_421> |
    <ex_epsv_421> |
    <ex_epsv_unsupported_421> |
    <ex_epsv_all_421> |
    <ex_rest_421> |
    <ex_rest_nondigit_421> |
    <ex_rest_space_421> |
    <ex_rest_nonprintable_421> |
    <ex_abor_421> |
    <ex_abor_ip_421> |
    <ex_abor_ip_nosynch_421> |
    <ex_syst_421> |
    <ex_stat_421> |
    <ex_stat_ip_421> |
    <ex_help_421> |
    <ex_site_421> |
    <ex_noop_421> |
    <ex_noop_bare_cr_421> |
    <ex_noop_split_421> |
    <ex_noop_lf_421> |
    <ex_opts_421> |
    <ex_opts_mlst_421> |
    <ex_opts_space_421> |
    <ex_feat_421> |
    <ex_feat_arg_421> |
    <ex_mdtm_421> |
    <ex_size_421> |
    <ex_mlst_421> |
    <ex_lang_421> |
    <ex_lang_feat_421> |
    <ex_lang_bad_tag_421> |
    <ex_auth_tls_421> |
    <ex_auth_tls_c_421> |
    <ex_auth_other_421> |
    <ex_auth_krb4_421> |
    <ex_auth_gssapi_421> |
    <ex_auth_unreg_421> |
    <ex_adat_noauth_421> |
    <ex_sec_base64_invalid_421> |
    <ex_pbsz_421> |
    <ex_pbsz_overflow_421> |
    <ex_pbsz_nondecimal_421> |
    <ex_prot_421> |
    <ex_prot_protected_421> |
    <ex_prot_invalid_421> |
    <ex_pbsz_prot_b_421> |
    <ex_pbsz_prot_a421> |
    <ex_pbsz_prot_p_b_421> |
    <ex_pbsz_prot_p_a421> |
    <ex_ccc_421> |
    <ex_ccc_arg_421> |
    <ex_mic_421> |
    <ex_conf_421> |
    <ex_enc_421> |
    <ex_retr_nodata_wait> |
    <ex_retr_nodata_421> |
    <ex_retr_missing_nodata_wait> |
    <ex_retr_missing_nodata_421> |
    <ex_list_nodata_wait> |
    <ex_list_nodata_421> |
    <ex_stor_nodata_wait> |
    <ex_stor_nodata_421> |
    <ex_stou_nodata_wait> |
    <ex_stou_nodata_421> |
    <ex_appe_nodata_wait> |
    <ex_appe_nodata_421> |
    <ex_nlst_nodata_wait> |
    <ex_nlst_nodata_421> |
    <ex_mlsd_nodata_wait> |
    <ex_mlsd_nodata_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421>
)
<state_main> ::= (
    <idle_main> <state_main> |
    <closing_main> <state_closed> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_rnfr_a> <state_rnto> |
    <ex_port_a> <state_data> |
    <ex_port_range_a> <state_data> |
    <ex_pasv_arg_a> <state_data> |
    <ex_pasv_a> <state_data> |
    <ex_eprt_v4_a> <state_data> |
    <ex_eprt_v6_a> <state_data> |
    <ex_eprt_v4_delim_a> <state_data> |
    <ex_eprt_v6_delim_a> <state_data> |
    <ex_eprt_incomplete_a> <state_data> |
    <ex_epsv_a> <state_data> |
    <ex_rest_a> <state_rest_nd> |
    <ex_rest_nondigit_a> <state_rest_nd> |
    <ex_rest_space_a> <state_rest_nd> |
    <ex_rest_nonprintable_a> <state_rest_nd> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_b> <state_auth> |
    <ex_auth_tls_c_a> <state_tls> |
    <ex_auth_tls_c_b> <state_auth> |
    <ex_auth_other_a> <state_tls> |
    <ex_auth_other_b> <state_auth> |
    <ex_auth_krb4_a> <state_tls> |
    <ex_auth_krb4_b> <state_auth> |
    <ex_auth_gssapi_a> <state_tls> |
    <ex_auth_gssapi_b> <state_auth> |
    <ex_auth_unreg_a> <state_tls> |
    <ex_auth_unreg_b> <state_auth> |
    <ex_prot_protected_a> <state_unmodeled_data> |
    <ex_pbsz_prot_p_a> <state_unmodeled_data> |
    <ex_mode_b_a> <state_fmt_b> |
    <ex_mode_c_a> <state_fmt_c> |
    <ex_stru_r_a> <state_fmt_r> |
    <ex_stru_p_a> <state_fmt_p>
)
# state data: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_data> ::= (
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_cwd_x> |
    <ex_cwd_special_x> |
    <ex_cwd_cr_lf_x> |
    <ex_cwd_sp_x> |
    <ex_cwd_iac_lone_x> |
    <ex_cwd_cr_bare_x> |
    <ex_cdup_x> |
    <ex_smnt_x> |
    <ex_mkd_x> |
    <ex_mkd_existing_x> |
    <ex_rmd_x> |
    <ex_pwd_x> |
    <ex_pwd_arg_x> |
    <ex_xcup_x> |
    <ex_xcwd_x> |
    <ex_xmkd_x> |
    <ex_xpwd_x> |
    <ex_xrmd_x> |
    <ex_dele_x> |
    <ex_rnfr_d_b> |
    <ex_rnto_noseq_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_type_optional_x> |
    <ex_type_invalid_x> |
    <ex_type_l_nosize_x> |
    <ex_type_l_nonnumeric_x> |
    <ex_stru_file_x> |
    <ex_stru_invalid_x> |
    <ex_mode_stream_x> |
    <ex_mode_invalid_x> |
    <ex_allo_x> |
    <ex_allo_nonnumeric_x> |
    <ex_allo_bad_record_x> |
    <ex_noarg_x> |
    <ex_noarg_rs_x> |
    <ex_noarg_m_x> |
    <ex_port_a> |
    <ex_port_b> |
    <ex_port_range_a> |
    <ex_port_range_b> |
    <ex_pasv_arg_a> |
    <ex_pasv_arg_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_eprt_v4_delim_a> |
    <ex_eprt_v4_delim_b> |
    <ex_eprt_v6_delim_a> |
    <ex_eprt_v6_delim_b> |
    <ex_eprt_af_x> |
    <ex_eprt_af_y> |
    <ex_eprt_incomplete_a> |
    <ex_eprt_incomplete_b> |
    <ex_eprt_malformed_x> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_epsv_unsupported_x> |
    <ex_epsv_unsupported_y> |
    <ex_epsv_all_a> |
    <ex_epsv_all_b> |
    <ex_rest_b> |
    <ex_rest_nondigit_b> |
    <ex_rest_space_b> |
    <ex_rest_nonprintable_b> |
    <ex_abor_x> |
    <ex_abor_ip_x> |
    <ex_abor_ip_nosynch_x> |
    <ex_syst_x> |
    <ex_syst_ok> |
    <ex_stat_x> |
    <ex_stat_ip_x> |
    <ex_help_x> |
    <ex_site_x> |
    <ex_noop_x> |
    <ex_noop_bare_cr_x> |
    <ex_noop_split> |
    <ex_noop_lf> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_opts_x> |
    <ex_opts_mlst_a> |
    <ex_opts_mlst_b> |
    <ex_opts_space_x> |
    <ex_feat> |
    <ex_feat_err> |
    <ex_feat_arg_x> |
    <ex_feat_arg_ok> |
    <ex_mdtm_ok> |
    <ex_size_ok> |
    <ex_mlst_ok> |
    <ex_mdtm_x> |
    <ex_size_x> |
    <ex_mlst_x> |
    <ex_lang_x> |
    <ex_lang_feat_x> |
    <ex_lang_bad_tag_x> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_adat_noauth_x> |
    <ex_adat_noauth_u_x> |
    <ex_sec_base64_invalid_x> |
    <ex_sec_base64_invalid_u_x> |
    <ex_pbsz_x> |
    <ex_pbsz_u_x> |
    <ex_pbsz_overflow_x> |
    <ex_pbsz_overflow_u_x> |
    <ex_pbsz_nondecimal_x> |
    <ex_pbsz_nondecimal_u_x> |
    <ex_prot_x> |
    <ex_prot_u_x> |
    <ex_prot_protected_b> |
    <ex_prot_protected_u_x> |
    <ex_prot_invalid_x> |
    <ex_prot_invalid_u_x> |
    <ex_pbsz_prot_b_x> |
    <ex_pbsz_prot_u_x> |
    <ex_pbsz_prot_a> |
    <ex_pbsz_prot_p_b_x> |
    <ex_pbsz_prot_p_u_x> |
    <ex_pbsz_prot_p_c> |
    <ex_ccc_x> |
    <ex_ccc_arg_x> |
    <ex_ccc_u_x> |
    <ex_mic_x> |
    <ex_mic_u_x> |
    <ex_conf_x> |
    <ex_conf_u_x> |
    <ex_enc_x> |
    <ex_enc_u_x> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_stou_arg_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_b>
)
<closing_data> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_cwd_421> |
    <ex_cwd_special_421> |
    <ex_cwd_cr_lf_421> |
    <ex_cwd_sp_421> |
    <ex_cwd_iac_lone_421> |
    <ex_cwd_cr_bare_421> |
    <ex_cdup_421> |
    <ex_smnt_421> |
    <ex_mkd_421> |
    <ex_mkd_existing_421> |
    <ex_rmd_421> |
    <ex_pwd_421> |
    <ex_pwd_arg_421> |
    <ex_xcup_421> |
    <ex_xcwd_421> |
    <ex_xmkd_421> |
    <ex_xpwd_421> |
    <ex_xrmd_421> |
    <ex_dele_421> |
    <ex_rnfr_d_421> |
    <ex_rnto_noseq_421> |
    <ex_type_mandatory_421> |
    <ex_type_ebcdic_421> |
    <ex_type_optional_421> |
    <ex_type_invalid_421> |
    <ex_type_l_nosize_421> |
    <ex_type_l_nonnumeric_421> |
    <ex_stru_file_421> |
    <ex_stru_invalid_421> |
    <ex_mode_stream_421> |
    <ex_mode_invalid_421> |
    <ex_allo_421> |
    <ex_allo_nonnumeric_421> |
    <ex_allo_bad_record_421> |
    <ex_noarg_421> |
    <ex_noarg_rs_421> |
    <ex_noarg_m_421> |
    <ex_port_421> |
    <ex_port_range_421> |
    <ex_pasv_arg_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_eprt_v4_delim_421> |
    <ex_eprt_v6_delim_421> |
    <ex_eprt_af_421> |
    <ex_eprt_incomplete_421> |
    <ex_eprt_malformed_421> |
    <ex_epsv_421> |
    <ex_epsv_unsupported_421> |
    <ex_epsv_all_421> |
    <ex_rest_421> |
    <ex_rest_nondigit_421> |
    <ex_rest_space_421> |
    <ex_rest_nonprintable_421> |
    <ex_abor_421> |
    <ex_abor_ip_421> |
    <ex_abor_ip_nosynch_421> |
    <ex_syst_421> |
    <ex_stat_421> |
    <ex_stat_ip_421> |
    <ex_help_421> |
    <ex_site_421> |
    <ex_noop_421> |
    <ex_noop_bare_cr_421> |
    <ex_noop_split_421> |
    <ex_noop_lf_421> |
    <ex_opts_421> |
    <ex_opts_mlst_421> |
    <ex_opts_space_421> |
    <ex_feat_421> |
    <ex_feat_arg_421> |
    <ex_mdtm_421> |
    <ex_size_421> |
    <ex_mlst_421> |
    <ex_lang_421> |
    <ex_lang_feat_421> |
    <ex_lang_bad_tag_421> |
    <ex_auth_tls_421> |
    <ex_adat_noauth_421> |
    <ex_sec_base64_invalid_421> |
    <ex_pbsz_421> |
    <ex_pbsz_overflow_421> |
    <ex_pbsz_nondecimal_421> |
    <ex_prot_421> |
    <ex_prot_protected_421> |
    <ex_prot_invalid_421> |
    <ex_pbsz_prot_b_421> |
    <ex_pbsz_prot_a421> |
    <ex_pbsz_prot_p_b_421> |
    <ex_pbsz_prot_p_a421> |
    <ex_ccc_421> |
    <ex_ccc_arg_421> |
    <ex_mic_421> |
    <ex_conf_421> |
    <ex_enc_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_stou_arg_wait> |
    <ex_stou_arg_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421>
)
<state_data> ::= (
    <idle_data> <state_data> |
    <closing_data> <state_closed> |
    <ev_data_closed> <state_main> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_b> <state_main> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_b> <state_main> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_rnfr_d_a> <state_rnto_data> |
    <ex_rest_a> <state_rest> |
    <ex_rest_nondigit_a> <state_rest> |
    <ex_rest_space_a> <state_rest> |
    <ex_rest_nonprintable_a> <state_rest> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_b> <state_auth> |
    <ex_prot_protected_a> <state_unmodeled_data> |
    <ex_pbsz_prot_p_a> <state_unmodeled_data> |
    <ex_retr_start> <state_main> |
    <ex_retr_missing_start> <state_main> |
    <ex_stor_start> <state_main> |
    <ex_stor_existing_start> <state_main> |
    <ex_stou_start> <state_main> |
    <ex_stou_arg_start> <state_main> |
    <ex_appe_start> <state_main> |
    <ex_list_start> <state_main> |
    <ex_nlst_start> <state_main> |
    <ex_mlsd_start> <state_main> |
    <ex_mode_b_a> <state_fmtd_b> |
    <ex_mode_c_a> <state_fmtd_c> |
    <ex_stru_r_a> <state_fmtd_r> |
    <ex_stru_p_a> <state_fmtd_p>
)
# state rnto: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_rnto> ::= (
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_pwd_after_rnfr_x> |
    <ex_noop_x> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed>
)
<closing_rnto> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_rnto_421> |
    <ex_pwd_after_rnfr_421> |
    <ex_noop_421>
)
<state_rnto> ::= (
    <idle_rnto> <state_rnto> |
    <closing_rnto> <state_closed> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_b> <state_main> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_b> <state_main> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_rnto_x> <state_main>
)
# state rnto_data: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_rnto_data> ::= (
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_pwd_after_rnfr_x> |
    <ex_noop_x> |
    <ex_telnet_do> |
    <ex_telnet_will>
)
<closing_rnto_data> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_rnto_data_421> |
    <ex_pwd_after_rnfr_421> |
    <ex_noop_421>
)
<state_rnto_data> ::= (
    <idle_rnto_data> <state_rnto_data> |
    <closing_rnto_data> <state_closed> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_b> <state_main> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_b> <state_main> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_rnto_data_x> <state_data> |
    <ev_data_closed> <state_rnto>
)
# state rest: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_rest> ::= (
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_pwd_after_rest_x> |
    <ex_noop_x> |
    <ex_telnet_do> |
    <ex_telnet_will>
)
<closing_rest> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_pwd_after_rest_421> |
    <ex_noop_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_stou_arg_wait> |
    <ex_stou_arg_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_rest> ::= (
    <idle_rest> <state_rest> |
    <closing_rest> <state_closed> |
    <ev_data_closed> <state_main> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_b> <state_main> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_b> <state_main> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_retr_start> <state_main> |
    <ex_retr_err> <state_data> |
    <ex_retr_missing_start> <state_main> |
    <ex_retr_missing_err> <state_data> |
    <ex_stor_start> <state_main> |
    <ex_stor_err> <state_data> |
    <ex_stor_existing_start> <state_main> |
    <ex_stor_existing_err> <state_data> |
    <ex_stou_start> <state_main> |
    <ex_stou_err> <state_data> |
    <ex_stou_arg_start> <state_main> |
    <ex_stou_arg_err> <state_data> |
    <ex_appe_start> <state_main> |
    <ex_appe_err> <state_data> |
    <ex_list_start> <state_main> |
    <ex_list_err> <state_data> |
    <ex_nlst_start> <state_main> |
    <ex_nlst_err> <state_data> |
    <ex_mlsd_start> <state_main> |
    <ex_mlsd_err> <state_data>
)
# state rest_nd: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_rest_nd> ::= (
    <ex_user_valid_relog_d> |
    <ex_user_wrong_relog_d> |
    <ex_acct_noseq_x> |
    <ex_acct_noseq_wrong_x> |
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_pwd_after_rest_x> |
    <ex_noop_x> |
    <ex_telnet_do> |
    <ex_telnet_will>
)
<closing_rest_nd> ::= (
    <ex_user_valid_relog_421> |
    <ex_user_wrong_relog_421> |
    <ex_acct_noseq_421> |
    <ex_acct_noseq_wrong_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_pwd_after_rest_421> |
    <ex_noop_421> |
    <ex_retr_nodata_wait> |
    <ex_retr_nodata_421> |
    <ex_retr_missing_nodata_wait> |
    <ex_retr_missing_nodata_421> |
    <ex_list_nodata_wait> |
    <ex_list_nodata_421> |
    <ex_stor_nodata_wait> |
    <ex_stor_nodata_421> |
    <ex_stou_nodata_wait> |
    <ex_stou_nodata_421> |
    <ex_appe_nodata_wait> |
    <ex_appe_nodata_421> |
    <ex_nlst_nodata_wait> |
    <ex_nlst_nodata_421> |
    <ex_mlsd_nodata_wait> |
    <ex_mlsd_nodata_421>
)
<state_rest_nd> ::= (
    <idle_rest_nd> <state_rest_nd> |
    <closing_rest_nd> <state_closed> |
    <ex_user_valid_relog_a> <state_pass> |
    <ex_user_valid_relog_b> <state_main> |
    <ex_user_valid_relog_c> <state_acct> |
    <ex_user_wrong_relog_a> <state_pass> |
    <ex_user_wrong_relog_b> <state_main> |
    <ex_user_wrong_relog_c> <state_acct> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_retr_nodata> <state_main> |
    <ex_retr_nodata_start> <state_main> |
    <ex_retr_missing_nodata> <state_main> |
    <ex_retr_missing_nodata_start> <state_main> |
    <ex_list_nodata> <state_main> |
    <ex_list_nodata_start> <state_main> |
    <ex_stor_nodata> <state_main> |
    <ex_stor_nodata_start> <state_main> |
    <ex_stou_nodata> <state_main> |
    <ex_stou_nodata_start> <state_main> |
    <ex_appe_nodata> <state_main> |
    <ex_appe_nodata_start> <state_main> |
    <ex_nlst_nodata> <state_main> |
    <ex_nlst_nodata_start> <state_main> |
    <ex_mlsd_nodata> <state_main> |
    <ex_mlsd_nodata_start> <state_main>
)
# state auth: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_auth> ::= (
    <ex_quit_b> |
    <ex_rein_b> |
    <ex_noop_x> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ex_auth_tls_b> |
    <ex_auth_tls_c> |
    <ex_auth_tls_u_x> |
    <ex_auth_tls_c_b> |
    <ex_auth_tls_c_c> |
    <ex_auth_other_b> |
    <ex_auth_other_c> |
    <ex_auth_other_u_x> |
    <ex_auth_krb4_b> |
    <ex_auth_krb4_c> |
    <ex_auth_gssapi_b> |
    <ex_auth_gssapi_c> |
    <ex_auth_unreg_b> |
    <ex_auth_unreg_c> |
    <ex_adat_b>
)
<closing_auth> ::= (
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_rein_421> |
    <ex_noop_421> |
    <ex_auth_tls_421> |
    <ex_auth_tls_c_421> |
    <ex_auth_other_421> |
    <ex_auth_krb4_421> |
    <ex_auth_gssapi_421> |
    <ex_auth_unreg_421> |
    <ex_adat_421> |
    <ex_adat_invalid_421>
)
<state_auth> ::= (
    <idle_auth> <state_auth> |
    <closing_auth> <state_closed> |
    <ex_rein_a> <state_user> |
    <ex_rein_120> <state_user> |
    <ex_auth_tls_a> <state_tls> |
    <ex_auth_tls_c_a> <state_tls> |
    <ex_auth_other_a> <state_tls> |
    <ex_auth_krb4_a> <state_tls> |
    <ex_auth_gssapi_a> <state_tls> |
    <ex_auth_unreg_a> <state_tls> |
    <ex_adat_a> <state_tls> |
    <ex_adat_c> <state_user> |
    <ex_adat_invalid_x> <state_user> |
    <ex_adat_u_x> <state_user>
)
# state fmt_b: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_b> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_b> |
    <ex_stru_file_x>
)
<closing_fmt_b> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_b> ::= (
    <idle_fmt_b> <state_fmt_b> |
    <closing_fmt_b> <state_closed> |
    <ex_port_a> <state_fmtd_b> |
    <ex_pasv_a> <state_fmtd_b> |
    <ex_eprt_v4_a> <state_fmtd_b> |
    <ex_eprt_v6_a> <state_fmtd_b> |
    <ex_epsv_a> <state_fmtd_b> |
    <ex_mode_c_a> <state_fmt_c> |
    <ex_stru_r_a> <state_fmt_br> |
    <ex_stru_p_a> <state_fmt_bp> |
    <ex_mode_stream_x> <state_main>
)
# state fmtd_b: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_b> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_b> |
    <ex_stru_file_x> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_b> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_b> ::= (
    <idle_fmtd_b> <state_fmtd_b> |
    <closing_fmtd_b> <state_closed> |
    <ex_mode_c_a> <state_fmtd_c> |
    <ex_stru_r_a> <state_fmtd_br> |
    <ex_stru_p_a> <state_fmtd_bp> |
    <ex_mode_stream_x> <state_data> |
    <ex_stor_bad_start_b> <state_fmt_b> |
    <ex_retr_start_b> <state_fmt_b> |
    <ex_retr_missing_start_b> <state_fmt_b> |
    <ex_stor_start_b> <state_fmt_b> |
    <ex_stor_existing_start_b> <state_fmt_b> |
    <ex_stou_start_b> <state_fmt_b> |
    <ex_appe_start_b> <state_fmt_b> |
    <ex_list_start_b> <state_fmt_b> |
    <ex_nlst_start_b> <state_fmt_b> |
    <ex_mlsd_start_b> <state_fmt_b>
)
# state fmt_c: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_c> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_b> |
    <ex_stru_p_b> |
    <ex_stru_file_x>
)
<closing_fmt_c> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_c> ::= (
    <idle_fmt_c> <state_fmt_c> |
    <closing_fmt_c> <state_closed> |
    <ex_port_a> <state_fmtd_c> |
    <ex_pasv_a> <state_fmtd_c> |
    <ex_eprt_v4_a> <state_fmtd_c> |
    <ex_eprt_v6_a> <state_fmtd_c> |
    <ex_epsv_a> <state_fmtd_c> |
    <ex_mode_b_a> <state_fmt_b> |
    <ex_stru_r_a> <state_fmt_cr> |
    <ex_stru_p_a> <state_fmt_cp> |
    <ex_mode_stream_x> <state_main>
)
# state fmtd_c: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_c> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_b> |
    <ex_stru_p_b> |
    <ex_stru_file_x> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_c> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_c> ::= (
    <idle_fmtd_c> <state_fmtd_c> |
    <closing_fmtd_c> <state_closed> |
    <ex_mode_b_a> <state_fmtd_b> |
    <ex_stru_r_a> <state_fmtd_cr> |
    <ex_stru_p_a> <state_fmtd_cp> |
    <ex_mode_stream_x> <state_data> |
    <ex_stor_bad_start_c> <state_fmt_c> |
    <ex_retr_start_c> <state_fmt_c> |
    <ex_retr_missing_start_c> <state_fmt_c> |
    <ex_stor_start_c> <state_fmt_c> |
    <ex_stor_existing_start_c> <state_fmt_c> |
    <ex_stou_start_c> <state_fmt_c> |
    <ex_appe_start_c> <state_fmt_c> |
    <ex_list_start_c> <state_fmt_c> |
    <ex_nlst_start_c> <state_fmt_c> |
    <ex_mlsd_start_c> <state_fmt_c>
)
# state fmt_r: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_r> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_a> |
    <ex_stru_p_b> |
    <ex_mode_stream_x>
)
<closing_fmt_r> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_r> ::= (
    <idle_fmt_r> <state_fmt_r> |
    <closing_fmt_r> <state_closed> |
    <ex_port_a> <state_fmtd_r> |
    <ex_pasv_a> <state_fmtd_r> |
    <ex_eprt_v4_a> <state_fmtd_r> |
    <ex_eprt_v6_a> <state_fmtd_r> |
    <ex_epsv_a> <state_fmtd_r> |
    <ex_mode_b_a> <state_fmt_br> |
    <ex_mode_c_a> <state_fmt_cr> |
    <ex_stru_p_a> <state_fmt_p> |
    <ex_stru_file_x> <state_main>
)
# state fmtd_r: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_r> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_a> |
    <ex_stru_p_b> |
    <ex_mode_stream_x> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_r> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_r> ::= (
    <idle_fmtd_r> <state_fmtd_r> |
    <closing_fmtd_r> <state_closed> |
    <ex_mode_b_a> <state_fmtd_br> |
    <ex_mode_c_a> <state_fmtd_cr> |
    <ex_stru_p_a> <state_fmtd_p> |
    <ex_stru_file_x> <state_data> |
    <ex_retr_start_r> <state_fmt_r> |
    <ex_retr_missing_start_r> <state_fmt_r> |
    <ex_stor_start_r> <state_fmt_r> |
    <ex_stor_existing_start_r> <state_fmt_r> |
    <ex_stou_start_r> <state_fmt_r> |
    <ex_appe_start_r> <state_fmt_r> |
    <ex_list_start> <state_fmt_r> |
    <ex_nlst_start> <state_fmt_r> |
    <ex_mlsd_start> <state_fmt_r>
)
# state fmt_p: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_p> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_a> |
    <ex_mode_stream_x>
)
<closing_fmt_p> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_p> ::= (
    <idle_fmt_p> <state_fmt_p> |
    <closing_fmt_p> <state_closed> |
    <ex_port_a> <state_fmtd_p> |
    <ex_pasv_a> <state_fmtd_p> |
    <ex_eprt_v4_a> <state_fmtd_p> |
    <ex_eprt_v6_a> <state_fmtd_p> |
    <ex_epsv_a> <state_fmtd_p> |
    <ex_mode_b_a> <state_fmt_bp> |
    <ex_mode_c_a> <state_fmt_cp> |
    <ex_stru_r_a> <state_fmt_r> |
    <ex_stru_file_x> <state_main>
)
# state fmtd_p: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_p> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_a> |
    <ex_mode_stream_x> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_p> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_p> ::= (
    <idle_fmtd_p> <state_fmtd_p> |
    <closing_fmtd_p> <state_closed> |
    <ex_mode_b_a> <state_fmtd_bp> |
    <ex_mode_c_a> <state_fmtd_cp> |
    <ex_stru_r_a> <state_fmtd_r> |
    <ex_stru_file_x> <state_data> |
    <ex_stor_bad_start_p> <state_fmt_p> |
    <ex_retr_start_p> <state_fmt_p> |
    <ex_retr_missing_start_p> <state_fmt_p> |
    <ex_stor_start_p> <state_fmt_p> |
    <ex_stor_existing_start_p> <state_fmt_p> |
    <ex_stou_start_p> <state_fmt_p> |
    <ex_appe_start_p> <state_fmt_p> |
    <ex_list_start> <state_fmt_p> |
    <ex_nlst_start> <state_fmt_p> |
    <ex_mlsd_start> <state_fmt_p>
)
# state fmt_br: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_br> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_a> |
    <ex_stru_p_b>
)
<closing_fmt_br> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_br> ::= (
    <idle_fmt_br> <state_fmt_br> |
    <closing_fmt_br> <state_closed> |
    <ex_port_a> <state_fmtd_br> |
    <ex_pasv_a> <state_fmtd_br> |
    <ex_eprt_v4_a> <state_fmtd_br> |
    <ex_eprt_v6_a> <state_fmtd_br> |
    <ex_epsv_a> <state_fmtd_br> |
    <ex_mode_c_a> <state_fmt_cr> |
    <ex_stru_p_a> <state_fmt_bp> |
    <ex_mode_stream_x> <state_fmt_r> |
    <ex_stru_file_x> <state_fmt_b>
)
# state fmtd_br: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_br> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_a> |
    <ex_stru_p_b> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_br> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_br> ::= (
    <idle_fmtd_br> <state_fmtd_br> |
    <closing_fmtd_br> <state_closed> |
    <ex_mode_c_a> <state_fmtd_cr> |
    <ex_stru_p_a> <state_fmtd_bp> |
    <ex_mode_stream_x> <state_fmtd_r> |
    <ex_stru_file_x> <state_fmtd_b> |
    <ex_stor_bad_start_b> <state_fmt_br> |
    <ex_retr_start_b> <state_fmt_br> |
    <ex_retr_missing_start_b> <state_fmt_br> |
    <ex_stor_start_b> <state_fmt_br> |
    <ex_stor_existing_start_b> <state_fmt_br> |
    <ex_stou_start_b> <state_fmt_br> |
    <ex_appe_start_b> <state_fmt_br> |
    <ex_list_start_b> <state_fmt_br> |
    <ex_nlst_start_b> <state_fmt_br> |
    <ex_mlsd_start_b> <state_fmt_br>
)
# state fmt_bp: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_bp> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_a>
)
<closing_fmt_bp> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_bp> ::= (
    <idle_fmt_bp> <state_fmt_bp> |
    <closing_fmt_bp> <state_closed> |
    <ex_port_a> <state_fmtd_bp> |
    <ex_pasv_a> <state_fmtd_bp> |
    <ex_eprt_v4_a> <state_fmtd_bp> |
    <ex_eprt_v6_a> <state_fmtd_bp> |
    <ex_epsv_a> <state_fmtd_bp> |
    <ex_mode_c_a> <state_fmt_cp> |
    <ex_stru_r_a> <state_fmt_br> |
    <ex_mode_stream_x> <state_fmt_p> |
    <ex_stru_file_x> <state_fmt_b>
)
# state fmtd_bp: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_bp> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_a> |
    <ex_mode_c_b> |
    <ex_stru_r_b> |
    <ex_stru_p_a> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_bp> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_bp> ::= (
    <idle_fmtd_bp> <state_fmtd_bp> |
    <closing_fmtd_bp> <state_closed> |
    <ex_mode_c_a> <state_fmtd_cp> |
    <ex_stru_r_a> <state_fmtd_br> |
    <ex_mode_stream_x> <state_fmtd_p> |
    <ex_stru_file_x> <state_fmtd_b> |
    <ex_stor_bad_start_bp> <state_fmt_bp> |
    <ex_retr_start_bp> <state_fmt_bp> |
    <ex_retr_missing_start_bp> <state_fmt_bp> |
    <ex_stor_start_bp> <state_fmt_bp> |
    <ex_stor_existing_start_bp> <state_fmt_bp> |
    <ex_stou_start_bp> <state_fmt_bp> |
    <ex_appe_start_bp> <state_fmt_bp> |
    <ex_list_start_b> <state_fmt_bp> |
    <ex_nlst_start_b> <state_fmt_bp> |
    <ex_mlsd_start_b> <state_fmt_bp>
)
# state fmt_cr: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_cr> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_a> |
    <ex_stru_p_b>
)
<closing_fmt_cr> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_cr> ::= (
    <idle_fmt_cr> <state_fmt_cr> |
    <closing_fmt_cr> <state_closed> |
    <ex_port_a> <state_fmtd_cr> |
    <ex_pasv_a> <state_fmtd_cr> |
    <ex_eprt_v4_a> <state_fmtd_cr> |
    <ex_eprt_v6_a> <state_fmtd_cr> |
    <ex_epsv_a> <state_fmtd_cr> |
    <ex_mode_b_a> <state_fmt_br> |
    <ex_stru_p_a> <state_fmt_cp> |
    <ex_mode_stream_x> <state_fmt_r> |
    <ex_stru_file_x> <state_fmt_c>
)
# state fmtd_cr: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_cr> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_a> |
    <ex_stru_p_b> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_cr> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_cr> ::= (
    <idle_fmtd_cr> <state_fmtd_cr> |
    <closing_fmtd_cr> <state_closed> |
    <ex_mode_b_a> <state_fmtd_br> |
    <ex_stru_p_a> <state_fmtd_cp> |
    <ex_mode_stream_x> <state_fmtd_r> |
    <ex_stru_file_x> <state_fmtd_c> |
    <ex_stor_bad_start_c> <state_fmt_cr> |
    <ex_retr_start_c> <state_fmt_cr> |
    <ex_retr_missing_start_c> <state_fmt_cr> |
    <ex_stor_start_c> <state_fmt_cr> |
    <ex_stor_existing_start_c> <state_fmt_cr> |
    <ex_stou_start_c> <state_fmt_cr> |
    <ex_appe_start_c> <state_fmt_cr> |
    <ex_list_start_c> <state_fmt_cr> |
    <ex_nlst_start_c> <state_fmt_cr> |
    <ex_mlsd_start_c> <state_fmt_cr>
)
# state fmt_cp: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmt_cp> ::= (
    <ex_port_b> |
    <ex_pasv_b> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_b> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_b> |
    <ex_stru_p_a>
)
<closing_fmt_cp> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421>
)
<state_fmt_cp> ::= (
    <idle_fmt_cp> <state_fmt_cp> |
    <closing_fmt_cp> <state_closed> |
    <ex_port_a> <state_fmtd_cp> |
    <ex_pasv_a> <state_fmtd_cp> |
    <ex_eprt_v4_a> <state_fmtd_cp> |
    <ex_eprt_v6_a> <state_fmtd_cp> |
    <ex_epsv_a> <state_fmtd_cp> |
    <ex_mode_b_a> <state_fmt_bp> |
    <ex_stru_r_a> <state_fmt_cr> |
    <ex_mode_stream_x> <state_fmt_p> |
    <ex_stru_file_x> <state_fmt_c>
)
# state fmtd_cp: exchanges that keep the state (idle), exchanges that end the session (closing)
<idle_fmtd_cp> ::= (
    <ex_port_a> |
    <ex_port_b> |
    <ex_pasv_a> |
    <ex_pasv_b> |
    <ex_eprt_v4_a> |
    <ex_eprt_v4_b> |
    <ex_eprt_v6_a> |
    <ex_eprt_v6_b> |
    <ex_epsv_a> |
    <ex_epsv_b> |
    <ex_noop_x> |
    <ex_type_mandatory_x> |
    <ex_type_ebcdic_a> |
    <ex_type_ebcdic_b> |
    <ex_telnet_do> |
    <ex_telnet_will> |
    <ev_data_closed> |
    <ex_mode_b_b> |
    <ex_mode_c_a> |
    <ex_stru_r_b> |
    <ex_stru_p_a> |
    <ex_stor_bad_err> |
    <ex_retr_err> |
    <ex_retr_missing_err> |
    <ex_stor_err> |
    <ex_stor_existing_err> |
    <ex_stou_err> |
    <ex_appe_err> |
    <ex_list_err> |
    <ex_nlst_err> |
    <ex_mlsd_err>
)
<closing_fmtd_cp> ::= (
    <ex_port_421> |
    <ex_pasv_421> |
    <ex_eprt_v4_421> |
    <ex_eprt_v6_421> |
    <ex_epsv_421> |
    <ex_quit_a> |
    <ex_quit_421> |
    <ex_noop_421> |
    <ex_mode_b_421> |
    <ex_mode_c_421> |
    <ex_stru_r_421> |
    <ex_stru_p_421> |
    <ex_mode_stream_421> |
    <ex_stru_file_421> |
    <ex_stor_bad_421> |
    <ex_retr_wait> |
    <ex_retr_421> |
    <ex_retr_missing_wait> |
    <ex_retr_missing_421> |
    <ex_stor_wait> |
    <ex_stor_421> |
    <ex_stor_existing_wait> |
    <ex_stor_existing_421> |
    <ex_stou_wait> |
    <ex_stou_421> |
    <ex_appe_wait> |
    <ex_appe_421> |
    <ex_list_wait> |
    <ex_list_421> |
    <ex_nlst_wait> |
    <ex_nlst_421> |
    <ex_mlsd_wait> |
    <ex_mlsd_421>
)
<state_fmtd_cp> ::= (
    <idle_fmtd_cp> <state_fmtd_cp> |
    <closing_fmtd_cp> <state_closed> |
    <ex_mode_b_a> <state_fmtd_bp> |
    <ex_stru_r_a> <state_fmtd_cr> |
    <ex_mode_stream_x> <state_fmtd_p> |
    <ex_stru_file_x> <state_fmtd_c> |
    <ex_stor_bad_start_cp> <state_fmt_cp> |
    <ex_retr_start_cp> <state_fmt_cp> |
    <ex_retr_missing_start_cp> <state_fmt_cp> |
    <ex_stor_start_cp> <state_fmt_cp> |
    <ex_stor_existing_start_cp> <state_fmt_cp> |
    <ex_stou_start_cp> <state_fmt_cp> |
    <ex_appe_start_cp> <state_fmt_cp> |
    <ex_list_start_c> <state_fmt_cp> |
    <ex_nlst_start_c> <state_fmt_cp> |
    <ex_mlsd_start_c> <state_fmt_cp>
)
# ---- RFC 2389 3.2, RFC 3659, RFC 2428, RFC 2228, RFC 2640: an extension the server advertised in FEAT is not answered 'not implemented'
where forall <e> in <ex_epsv_b>: not denied_though_advertised(<e>, 'EPSV')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_eprt_v4_b>: not denied_though_advertised(<e>, 'EPRT') or restricted(<e>)  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_mdtm_x>: not denied_though_advertised(<e>, 'MDTM')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_size_x>: not denied_though_advertised(<e>, 'SIZE')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_mlst_x>: not denied_though_advertised(<e>, 'MLST')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_mlsd_err>: not denied_though_advertised(<e>, 'MLST')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_lang_x>: not denied_though_advertised(<e>, 'LANG')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_lang_feat_x>: not denied_though_advertised(<e>, 'LANG')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_lang_bad_tag_x>: not denied_though_advertised(<e>, 'LANG')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_auth_tls_c>: not denied_though_advertised(<e>, 'AUTH')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_pbsz_x>: not denied_though_advertised(<e>, 'PBSZ')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_pbsz_prot_a>: not denied_though_advertised(<e>, 'PROT')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_pbsz_prot_p_c>: not denied_though_advertised(<e>, 'PROT')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_rest_b>: not denied_though_advertised(<e>, 'REST STREAM')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_epsv_unsupported_y>: not denied_though_advertised(<e>, 'EPSV')  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
# EPRT with an unknown network protocol (<ex_eprt_af_y>): FINAL DECISION (C58/C120/C142): 500, 501, 502, 522 and 530 are accepted whether or not EPRT was advertised; RFC 2428 2 makes only the text format of a 522 reply mandatory
where forall <e> in <ex_epsv_unsupported_y>: not epsv_shown(<e>)
# RFC 2228 8.2: once the session showed RFC 2228 support (FEAT lists AUTH/PBSZ/PROT, or an earlier security success) only the documented codes are accepted
where forall <e> in <ex_auth_tls_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_auth_other_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_adat_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_adat_noauth_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_sec_base64_invalid_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_pbsz_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_pbsz_overflow_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_pbsz_nondecimal_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_prot_invalid_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_prot_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_prot_protected_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_pbsz_prot_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_pbsz_prot_p_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_ccc_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_mic_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_conf_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_enc_u_x>: not rfc2228_shown(<e>)
where forall <e> in <ex_auth_tls_c_c>: not (rfc2228_shown(<e>) and reply_code_of(<e>) in ('530', '503', '550'))
where forall <e> in <ex_auth_unreg_c>: not (rfc2228_shown(<e>) and reply_code_of(<e>) in ('530', '503', '550'))
# RFC 2228 5.2: 63z replies only after a successful security data exchange
where forall <e> in <ex_mic_x>: not (reply_code_of(<e>) in ('631', '632', '633') and not security_exchange_done(<e>))  # RFC 2228 5.2: protected replies only after a successful security data exchange
where forall <e> in <ex_conf_x>: not (reply_code_of(<e>) in ('631', '632', '633') and not security_exchange_done(<e>))  # RFC 2228 5.2: protected replies only after a successful security data exchange
where forall <e> in <ex_enc_x>: not (reply_code_of(<e>) in ('631', '632', '633') and not security_exchange_done(<e>))  # RFC 2228 5.2: protected replies only after a successful security data exchange
# RFC 2389 3.2 / RFC 3659 / RFC 2640 / RFC 4217: FEAT lists every extension the session used successfully (checked on every FEAT reply and on every use)
where forall <e> in <ex_mdtm_ok>: feat_consistent(<e>)
where forall <e> in <ex_size_ok>: feat_consistent(<e>)
where forall <e> in <ex_mlst_ok>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_start>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_wait>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_nodata_start>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_nodata_wait>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_start_b>: feat_consistent(<e>)
where forall <e> in <ex_mlsd_start_c>: feat_consistent(<e>)
where forall <e> in <ex_opts_mlst_a>: feat_consistent(<e>)
where forall <e> in <ex_rest_a>: feat_consistent(<e>)
where forall <e> in <ex_rest_space_a>: feat_consistent(<e>)
where forall <e> in <ex_rest_nonprintable_a>: feat_consistent(<e>)
where forall <e> in <ex_lang_x>: feat_consistent(<e>)
where forall <e> in <ex_lang_feat_x>: feat_consistent(<e>)
where forall <e> in <ex_opts_x>: feat_consistent(<e>)
where forall <e> in <ex_pbsz_x>: feat_consistent(<e>)
where forall <e> in <ex_prot_x>: feat_consistent(<e>)
where forall <e> in <ex_prot_protected_a>: feat_consistent(<e>)
where forall <e> in <ex_pbsz_prot_a>: feat_consistent(<e>)
where forall <e> in <ex_pbsz_prot_p_a>: feat_consistent(<e>)
where forall <e> in <ex_pbsz_prot_p_c>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_a>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_b>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_c_a>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_c_b>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_c>: feat_consistent(<e>)
where forall <e> in <ex_auth_tls_c_c>: feat_consistent(<e>)
where forall <e> in <ex_rest_b>: feat_consistent(<e>)
where forall <e> in <ex_rest_nondigit_b>: feat_consistent(<e>)
where forall <e> in <ex_rest_space_b>: feat_consistent(<e>)
where forall <e> in <ex_rest_nonprintable_b>: feat_consistent(<e>)
where forall <e> in <ex_opts_mlst_b>: feat_consistent(<e>)
where forall <e> in <ex_opts_space_x>: feat_consistent(<e>)
where forall <e> in <ex_rest_nondigit_b>: not rest_denied_though_advertised(<e>)  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_rest_space_b>: not rest_denied_though_advertised(<e>)  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_rest_nonprintable_b>: not rest_denied_though_advertised(<e>)  # RFC 2389 3.2: an advertised extension is not answered 'not implemented'
where forall <e> in <ex_feat_err>: not feat_denied_after_use(<e>)
# RFC 2228 Appendix I: AUTH GSSAPI is answered 334 once GSSAPI support is shown; Appendix II: 235 after KERBEROS_V4 carries ADAT=base64
where forall <e> in <ex_auth_gssapi_a>: not gssapi_shown(<e>)
where forall <e> in <ex_auth_gssapi_c>: not gssapi_shown(<e>)
where forall <e> in <ex_auth_krb4_a>: not krb4_shown(<e>)
where forall <e> in <ex_auth_krb4_c>: not krb4_shown(<e>)
where forall <e> in <ex_adat_a>: adat_reply_ok(<e>)
# RFC 2228 3: after a successful security data exchange PBSZ is answered 200 and an unprotected CCC 533
where forall <e> in <ex_pbsz_x>: not (security_exchange_done(<e>) and reply_code_of(<e>) != '200')  # RFC 2228 5.2: protected replies only after a successful security data exchange
where forall <e> in <ex_ccc_x>: not (security_exchange_done(<e>) and reply_code_of(<e>) != '533')  # RFC 2228 5.2: protected replies only after a successful security data exchange
# RFC 959 3.1.2, 3.4: a structure or mode the server accepted once is accepted again (no refusal after a 200)
where forall <e> in <ex_stru_r_b>: not accepted_before(<e>, '<ex_stru_r_a>')
where forall <e> in <ex_stru_p_b>: not accepted_before(<e>, '<ex_stru_p_a>')
where forall <e> in <ex_mode_b_b>: not accepted_before(<e>, '<ex_mode_b_a>')
where forall <e> in <ex_mode_c_b>: not accepted_before(<e>, '<ex_mode_c_a>')
# RFC 2228 3 PROT: 'must be preceded by a successful protection buffer size negotiation' binds the client; the server's 503 is only 'should': no where on the reply
# the PROT directly after a PBSZ answered 200 is the composed exchange (<ex_pbsz_prot_a>, <ex_pbsz_prot_p_a>, <ex_pbsz_prot_p_c>): the standalone PROT exchanges never follow it, so every session parses one way
where forall <e> in <ex_prot_x>: not after_pbsz_ok(<e>)
where forall <e> in <ex_prot_protected_a>: not after_pbsz_ok(<e>)
where forall <e> in <ex_prot_protected_b>: not after_pbsz_ok(<e>)
where forall <e> in <ex_prot_u_x>: not after_pbsz_ok(<e>)
where forall <e> in <ex_prot_protected_u_x>: not after_pbsz_ok(<e>)
# RFC 2389 4 / RFC 3659 7.9: once FEAT has advertised UTF8 or MLST, OPTS for them is recognized: no 500/502 (above) and a well-formed request gets 200
where forall <e> in <ex_lang_x>: not (reply_code_of(<e>) in ('500', '502') and rfc2640_shown(<e>))
where forall <e> in <ex_lang_bad_tag_x>: not (reply_code_of(<e>) in ('500', '502') and rfc2640_shown(<e>))
where forall <e> in <ex_lang_feat_x>: not (reply_code_of(<e>) in ('500', '502') and rfc2640_shown(<e>))
# RFC 2389 4: OPTS UTF8 has no option defined in refs/spec (RFC 2640 names none): whether an option is 'recognized and appropriate' is not shown, so a refusal is accepted there
# RFC 3659 7.9 / RFC 2389 4: once the session showed MLST (FEAT line, MLST/MLSD success, OPTS MLST 200), a well-formed OPTS MLST after login is answered 200 (451 temporary error)
where forall <e> in <ex_opts_mlst_b>: prelogin(<e>) or not mlst_shown(<e>) or reply_code_of(<e>) == '451'
where forall <e> in <ex_opts_mlst_b>: not (reply_code_of(<e>) in ('500', '502') and opts_ext_shown(<e>))
where forall <e> in <ex_opts_space_x>: not (reply_code_of(<e>) in ('500', '502') and opts_ext_shown(<e>))
# RFC 2428 2: once EPRT is shown (FEAT or an earlier 200), a valid AF 1 EPRT is answered 200 (AF 2 may be refused with 500/501/502/522/530: no mandatory reply)
where forall <e> in <ex_eprt_v4_b>: not eprt_shown(<e>) or restricted(<e>)
where forall <e> in <ex_eprt_v4_delim_b>: not eprt_shown(<e>) or restricted(<e>)
# RFC 2428 2: AF 2 (IPv6): a valid EPRT of a server that showed EPRT is answered 200, or 522 where the protocol is not supported
where forall <e> in <ex_eprt_v6_b>: not eprt_shown(<e>) or restricted(<e>) or reply_code_of(<e>) in ('200', '522')
where forall <e> in <ex_eprt_v6_delim_b>: not eprt_shown(<e>) or restricted(<e>) or reply_code_of(<e>) in ('200', '522')
# RFC 2640 4.2: LANG without tag, or with a tag FEAT advertised, is answered 200 once FEAT advertised LANG
where forall <e> in <ex_lang_x>: not lang_bad_after_feat(<e>)
where forall <e> in <ex_lang_feat_x>: not lang_bad_after_feat(<e>)
# RFC 3659 5.3: once FEAT lists REST STREAM, a REST parameter that is no 1*DIGIT is answered with an error
where forall <e> in <ex_rest_nondigit_a>: 'REST STREAM' not in feat_labels(<e>)  # RFC 2428 2, 3: 522 is mandatory only where the extension is advertised
where forall <e> in <ex_pbsz_x>: pbsz_reply_ok(<e>)
where forall <t> in <reply_text>: text_utf8_ok(<t>)
# RFC 2389 4: OPTS must be implemented whenever FEAT is
where forall <e> in <ex_opts_x>: not (reply_code_of(<e>) in ('500', '502') and opts_ext_shown(<e>))
# RFC 959 4.2 / 5.4: before login the reply is 530 (or the table's refusal); a session that was logged in earlier (re-issued USER, the old login may still hold) accepts every reply
where forall <e> in <ex_unauth_x>: unauth_reply_ok(<e>, '530,500,501,502,503')
where forall <e> in <ex_unauth_m_x>: unauth_reply_ok(<e>, '530,500,501,503', True)
where forall <e> in <ex_unauth_port_x>: unauth_reply_ok(<e>, '530,500,501,503', True)
where forall <e> in <ex_unauth_pasv_x>: unauth_reply_ok(<e>, '530,500,501,503', True)
where forall <e> in <ex_unauth_param_x>: unauth_reply_ok(<e>, '200,202,214,530,500,501,503,504', True)

# ============================== REPLY FIELDS ================================================================
# RFC 959 4.2: <reply> ::= code SP text CRLF; text may be empty (RFC 2640 4.2: code CRLF); Telnet NVT text (8-bit clean per RFC 2640 3.2)
# RFC 854: CR is followed by LF or NUL (a lone CR is sent as CR NUL); IAC (255) in text is doubled (C28-C30)
<text_unit> ::= r'[^\r\xff]' | '\r\x00' | '\xff\xff'  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<reply_text> ::= <text_unit>*  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<reply_tail> ::= ' ' <reply_text> <crlf> | <crlf>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# intermediate lines of a multi-line reply never start with three digits (RFC 959 4.2: the server pads them)
<mid_head> ::= r'[^0-9\r\xff]' | r'[0-9]' r'[^0-9\r\xff]' | r'[0-9]{2}' r'[^0-9\r\xff]' | '\r\x00' | '\xff\xff'  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<reply_mid> ::= <mid_head> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf> | <mid_unpadded>  # [PFB-FTP-T1] see README.md
<mid_unpadded> ::= r'[0-9]{3}' '-' <text_unit>* <crlf>  # [PFB-FTP-T1] see README.md
where forall <x> in <mid_unpadded>: tolerated("mid_line_unpadded")  # [PFB-FTP-T1] see README.md
# text without digits / parentheses in front of the host-port, port or protocol list (NVT forms kept)
<tu_nodigit> ::= r'[^0-9\r(\xff]' | '\r\x00' | '\xff\xff'  # RFC 959 5.4
<tu_noparen> ::= r'[^()\r\xff]' | '\r\x00' | '\xff\xff'  # RFC 959 5.4
# code groups with their own text format; each also has the multi-line form (RFC 959 4.2): RFC 959 4.2 defines only the frame (first line, intermediate lines, last line), so the
# formatted part may be on ANY line: the form is chosen by the FIRST line that carries the formatted shape (first line / an intermediate line / the last line); every line before it
# is a plain line that cannot carry the shape (<npK_line>, <npK_mid>: a negative lookahead for the shape of the reply), so each reply parses one way
# RFC 959 4.2.1 110: text exactly 'MARK yyyy = mmmm'; yyyy, mmmm: restart marker information (RFC 959 3.5)
<mark_body> ::= 'MARK ' <pr_string> ' = ' <pr_string> <crlf>  # RFC 959 5.4
<np110_u> ::= r'(?! ?MARK )(?:[^\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np110_line> ::= <np110_u> <text_unit>* <crlf> | <crlf>  # RFC 959 5.4
<np110_mu> ::= r'(?! ?MARK )(?:[^0-9\r\xff]|[0-9][^0-9\r\xff]|[0-9]{2}[^0-9\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<mark_mid> ::= <mark_body> | ' ' <mark_body>  # RFC 959 5.4
<np110_mid> ::= <np110_mu> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf>  # RFC 959 5.4
<r110> ::= '110 ' <mark_body> | '110-' <mark_body> <reply_mid>* '110' <reply_tail> | '110-' <np110_line> <np110_mid>* <mark_mid> <reply_mid>* '110' <reply_tail> | '110-' <np110_line> <np110_mid>* '110 ' <mark_body>  # RFC 959 4.2.1 110
<file_body> ::= 'FILE: ' <pathname_nvt> <crlf>  # RFC 959 5.4
<npstou_u> ::= r'(?! ?FILE: )(?:[^\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<npstou_line> ::= <npstou_u> <text_unit>* <crlf> | <crlf>  # RFC 959 5.4
<npstou_mu> ::= r'(?! ?FILE: )(?:[^0-9\r\xff]|[0-9][^0-9\r\xff]|[0-9]{2}[^0-9\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<file_mid> ::= <file_body> | ' ' <file_body>  # RFC 959 5.4
<npstou_mid> ::= <npstou_mu> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf>  # RFC 959 5.4
<r125_stou> ::= '125 ' <file_body> | '125-' <file_body> <reply_mid>* '125' <reply_tail> | '125-' <npstou_line> <npstou_mid>* <file_mid> <reply_mid>* '125' <reply_tail> | '125-' <npstou_line> <npstou_mid>* '125 ' <file_body>  # RFC 1123 4.1.2.9
<r150_stou> ::= '150 ' <file_body> | '150-' <file_body> <reply_mid>* '150' <reply_tail> | '150-' <npstou_line> <npstou_mid>* <file_mid> <reply_mid>* '150' <reply_tail> | '150-' <npstou_line> <npstou_mid>* '150 ' <file_body>  # RFC 1123 4.1.2.9
<r125> ::= '125' <reply_tail> | '125-' <reply_text> <crlf> <reply_mid>* '125' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r150> ::= '150' <reply_tail> | '150-' <reply_text> <crlf> <reply_mid>* '150' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# RFC 959 4.2.1 211, 212, 213, 214: system / directory / file status and help; multi-line allowed
<r211> ::= '211' <reply_tail> | '211-' <reply_text> <crlf> <reply_mid>* '211' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r213> ::= '213' <reply_tail> | '213-' <reply_text> <crlf> <reply_mid>* '213' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# RFC 959 5.4 SYST: 215 NAME system type (first word an official system name, RFC 943 list not part of the refs)
<syst_body> ::= r'[^ \r\n\xff]+' (' ' <reply_text>)? <crlf>  # RFC 959 5.4
<syst_mid> ::= <mid_head> <text_unit>* <crlf>  # RFC 959 5.4
<r215_syst> ::= '215 ' <syst_body> | '215-' <syst_body> <reply_mid>* '215' <reply_tail> | '215-' <crlf> <crlf>* <syst_mid> <reply_mid>* '215' <reply_tail> | '215-' <crlf> <crlf>* '215 ' <syst_body>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# RFC 959 4.2.1 227: Entering Passive Mode (h1,h2,h3,h4,p1,p2)
<pasv_body> ::= <tu_nodigit>* ( '(' <host_port> ')' | <host_port> ) <reply_text> <crlf>  # RFC 959 5.4
<np227_u> ::= r'(?!(?:[^\r\n]|\r\x00)*[0-9]+(?:,[0-9]+){5})(?:[^\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np227_line> ::= <np227_u> <text_unit>* <crlf> | <crlf>  # RFC 959 5.4
<np227_mu> ::= r'(?!(?:[^\r\n]|\r\x00)*[0-9]+(?:,[0-9]+){5})(?:[^0-9\r\xff]|[0-9][^0-9\r\xff]|[0-9]{2}[^0-9\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np227_mid> ::= <np227_mu> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf>  # RFC 959 5.4
<pasv_mid> ::= <tu_nodigit>+ ( '(' <host_port> ')' | <host_port> ) <reply_text> <crlf> | '(' <host_port> ')' <reply_text> <crlf>  # RFC 959 5.4
<r227> ::= '227 ' <pasv_body> | '227-' <pasv_body> <reply_mid>* '227' <reply_tail> | '227-' <np227_line> <np227_mid>* <pasv_mid> <reply_mid>* '227' <reply_tail> | '227-' <np227_line> <np227_mid>* '227 ' <pasv_body>  # RFC 959 4.2.1 227
# RFC 2428 3: 229 text (<d><d><d><tcp-port><d>) (the parenthesised part ends the text)
<epsv_paren> ::= '(' r'[\x21-\x7e]' r'[\x21-\x7e]' r'[\x21-\x7e]' r'[0-9]+' r'[\x21-\x7e]' ')'  # RFC 2428 3
where forall <e> in <epsv_paren>: delimiters_equal(str(<e>))  # RFC 2428 3: the four delimiters are the same character
<epsv_body> ::= <tu_noparen>* <epsv_paren> <crlf>  # RFC 959 5.4
<r229> ::= '229 ' <epsv_body> | '229-' <reply_text> <crlf> <reply_mid>* '229 ' <epsv_body>  # RFC 2428 3
# RFC 959 4.2.1 257: "PATHNAME" with doubled quotes inside the quoted name (NVT forms CR NUL and IAC IAC inside)
<quoted_pathname> ::= r'"([^"\r\n\xff]|""|\r\x00\n|\r\x00|\xff\xff)*"'  # RFC 959 4.2.1 257
<quoted_body> ::= <quoted_pathname> <reply_text> <crlf>  # RFC 959 5.4
<np257_u> ::= r'(?! ?")(?:[^\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np257_line> ::= <np257_u> <text_unit>* <crlf> | <crlf>  # RFC 959 5.4
<np257_mu> ::= r'(?! ?")(?:[^0-9\r\xff]|[0-9][^0-9\r\xff]|[0-9]{2}[^0-9\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<quoted_mid> ::= <quoted_body> | ' ' <quoted_body>  # RFC 959 5.4
<np257_mid> ::= <np257_mu> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf>  # RFC 959 5.4
<r257> ::= '257 ' <quoted_body> | '257-' <quoted_body> <reply_mid>* '257' <reply_tail> | '257-' <np257_line> <np257_mid>* <quoted_mid> <reply_mid>* '257' <reply_tail> | '257-' <np257_line> <np257_mid>* '257 ' <quoted_body> | <r257_unquoted>  # [PFB-FTP-T8] see README.md
<r257_unquoted> ::= '257 ' <np257_line> | '257-' <np257_line> <np257_mid>* '257 ' <np257_line>  # [PFB-FTP-T8] see README.md
where forall <x> in <r257_unquoted>: tolerated("reply_257_no_path") and mkd_reply(<x>)  # [PFB-FTP-T8] see README.md
# RFC 2428 2: 522 text (prot1,...,protn): free text without parentheses, then the parenthesised comma separated list ends the text
<prot_list> ::= '(' r'[0-9]+(,[0-9]+)*' ')'  # RFC 2228 3, 5; RFC 4217
<r522_body> ::= <tu_noparen>* <prot_list> <crlf>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<np522_u> ::= r'(?!(?:[^\r\n]|\r\x00)*\([0-9]+(?:,[0-9]+)*\))(?:[^\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np522_line> ::= <np522_u> <text_unit>* <crlf> | <crlf>  # RFC 959 5.4
<np522_mu> ::= r'(?!(?:[^\r\n]|\r\x00)*\([0-9]+(?:,[0-9]+)*\))(?:[^0-9\r\xff]|[0-9][^0-9\r\xff]|[0-9]{2}[^0-9\r\xff]|\r\x00|\xff\xff)'  # RFC 959 5.4
<np522_mid> ::= <np522_mu> <text_unit>* <crlf> | r'[0-9]{1,2}' <crlf> | <crlf>  # RFC 959 5.4
<r522_mid> ::= r'[^0-9\r\xff()]' <tu_noparen>* <prot_list> <crlf> | <prot_list> <crlf>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r522> ::= '522 ' <r522_body> | '522-' <r522_body> <reply_mid>* '522' <reply_tail> | '522-' <np522_line> <np522_mid>* <r522_mid> <reply_mid>* '522' <reply_tail> | '522-' <np522_line> <np522_mid>* '522 ' <r522_body>  # RFC 2428 2
# RFC 3659 3.1 MDTM: 213 SP time-val (single line) ; 4.1 SIZE: 213 SP 1*DIGIT (single line)
<time_val> ::= r'[0-9]{14}(\.[0-9]+)?'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
where forall <t> in <time_val>: valid_time_val(str(<t>))  # RFC 3659 2.3: time-val
<r213_mdtm> ::= '213 ' <time_val> <crlf>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<r213_size> ::= '213 ' r'[0-9]+' <crlf>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 2228 5.2 63z: protected reply, base64 text without line breaks (the base 64 rule of the sent arguments)
<base64_text> ::= <base64_data>  # RFC 2228 5.2, 10
<r631> ::= '631' ' ' <base64_text> <crlf> | '631-' <base64_text> <crlf> ('631-' <base64_text> <crlf>)* '631 ' <base64_text> <crlf>  # RFC 2228 5.2, 10
<r632> ::= '632' ' ' <base64_text> <crlf> | '632-' <base64_text> <crlf> ('632-' <base64_text> <crlf>)* '632 ' <base64_text> <crlf>  # RFC 2228 5.2, 10
<r633> ::= '633' ' ' <base64_text> <crlf> | '633-' <base64_text> <crlf> ('633-' <base64_text> <crlf>)* '633 ' <base64_text> <crlf>  # RFC 2228 5.2, 10
# RFC 2389 3.2 FEAT: no-features = "211" SP *TCHAR CRLF ; feature-listing = "211-" *TCHAR CRLF 1*( SP feature CRLF ) "211 End" CRLF
# feature = feature-label [SP feature-parms]; feature-label = 1*VCHAR; feature-parms = 1*TCHAR. The features of RFC 3659 (MDTM, SIZE, REST STREAM,
# TVFS, MLST), RFC 2640 (UTF8, LANG), RFC 2228/4217 (AUTH, PBSZ, PROT), RFC 2428 (EPRT, EPSV) have rules of their own, each with
# optional parameters; a generic line accepts any other extension.
<feat_params> ::= r'[\x09\x20-\x7e]+'  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_mdtm> ::= ' ' r'[Mm][Dd][Tt][Mm]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_size> ::= ' ' r'[Ss][Ii][Zz][Ee]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_tvfs> ::= ' ' r'[Tt][Vv][Ff][Ss]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_utf8> ::= ' ' r'[Uu][Tt][Ff]8' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_rest_stream> ::= ' ' r'[Rr][Ee][Ss][Tt]' ' ' r'[Ss][Tt][Rr][Ee][Aa][Mm]' <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_eprt> ::= ' ' r'[Ee][Pp][Rr][Tt]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_epsv> ::= ' ' r'[Ee][Pp][Ss][Vv]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_pbsz> ::= ' ' r'[Pp][Bb][Ss][Zz]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_prot> ::= ' ' r'[Pp][Rr][Oo][Tt]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_auth> ::= ' ' r'[Aa][Uu][Tt][Hh]' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
# RFC 2640 4.3: lang-feat = SP "LANG" SP lang-fact *(";" lang-fact); the tag is the one of the LANG command, a trailing "*" marks the current language
<feat_lang_tag> ::= <lang_tag> r'\*'?  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_lang> ::= ' ' r'[Ll][Aa][Nn][Gg]' ' ' <feat_lang_tag> (';' <feat_lang_tag>)* <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_factname> ::= r'[A-Za-z0-9,.:!@#$%^&()_+?/\\\x22\x27-]+'
<feat_mlst_fact> ::= <feat_factname> r'\*'? ';'  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_mlst> ::= ' ' r'[Mm][Ll][Ss][Tt]' <crlf> | ' ' r'[Mm][Ll][Ss][Tt]' ' ' <feat_mlst_fact>+ <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_other> ::= ' ' r'(?!(?:[Mm][Dd][Tt][Mm]|[Ss][Ii][Zz][Ee]|[Tt][Vv][Ff][Ss]|[Uu][Tt][Ff]8|[Rr][Ee][Ss][Tt]|[Ee][Pp][Rr][Tt]|[Ee][Pp][Ss][Vv]|[Pp][Bb][Ss][Zz]|[Pp][Rr][Oo][Tt]|[Aa][Uu][Tt][Hh]|[Ll][Aa][Nn][Gg]|[Mm][Ll][Ss][Tt])(?![\x21-\x7e]))[\x21-\x7e]+' (' ' <feat_params>)? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_rest_other> ::= ' ' r'[Rr][Ee][Ss][Tt]' (' ' r'(?![Ss][Tt][Rr][Ee][Aa][Mm](?![\s\S]))[\x09\x20-\x7e]+')? <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
# RFC 2389 3.2: feature = feature-label [SP feature-parms]: a LANG line with no parameters or parameters that are no tag list (the RFC 2640 4.3 form is <feat_lang>)
<feat_lang_other> ::= ' ' r'[Ll][Aa][Nn][Gg]' <crlf> | ' ' r'[Ll][Aa][Nn][Gg]' ' ' r'(?!(?:[A-Za-z]{1,8}(?:-[A-Za-z]{1,8})*\*?)(?:;[A-Za-z]{1,8}(?:-[A-Za-z]{1,8})*\*?)*(?![\x09\x20-\x7e]))[\x09\x20-\x7e]+' <crlf>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<feat_line> ::= <feat_mdtm> | <feat_size> | <feat_tvfs> | <feat_utf8> | <feat_rest_stream> | <feat_eprt> | <feat_epsv> | <feat_pbsz> | <feat_prot> | <feat_auth> | <feat_lang> | <feat_lang_other> | <feat_mlst> | <feat_other> | <feat_rest_other>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
# RFC 2389 3.2: the last line of a feature listing is exactly "211 End" (ABNF literals are case-insensitive); other reply lines MUST be exactly as specified
<feat_end> ::= '211 ' r'[Ee][Nn][Dd]' <crlf> | <feat_end_text>  # [PFB-FTP-T2] see README.md
<feat_end_text> ::= '211 ' r'[Ee][Nn][Dd]' <text_unit>+ <crlf>  # [PFB-FTP-T2] see README.md
where forall <x> in <feat_end_text>: tolerated("feat_end_text")  # [PFB-FTP-T2] see README.md
# <feat_end>: RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
<r211_feat> ::= '211' ' ' <reply_text> <crlf> | '211-' <reply_text> <crlf> <feat_line>+ <feat_end>  # RFC 2389 3.2; RFC 3659 3.3, 4.3, 5.4, 6.3, 7.8; RFC 2640 3.2, 4.3; RFC 4217 6
where forall <f> in <r211_feat>: feat_consistent(<f>)
# RFC 3659 7.2 MLST/MLSD entries: entry = [ facts ] SP pathname ; facts = 1*( fact ";" ) ; fact = factname "=" value (RFC 3659 7.5)
# RFC 3659 2.1: RCHAR; token = 1*RCHAR; SCHAR = RCHAR / "="; value = *SCHAR
<rchar> ::= r'[A-Za-z0-9,.:!@#$%^&()_+?/\\\x22\x27-]'
<rtoken> ::= r'[A-Za-z0-9,.:!@#$%^&()_+?/\\\x22\x27-]+'
<schar> ::= r'[A-Za-z0-9,.:!@#$%^&()_+?/\\\x22\x27=-]'
<os_name> ::= r'(?![Xx](?![\s\S]))[A-Za-z0-9/_-]+'  # RFC 959 5.4
<fn_size> ::= r'[Ss][Ii][Zz][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_modify> ::= r'[Mm][Oo][Dd][Ii][Ff][Yy]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_create> ::= r'[Cc][Rr][Ee][Aa][Tt][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_type> ::= r'[Tt][Yy][Pp][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_unique> ::= r'[Uu][Nn][Ii][Qq][Uu][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_perm> ::= r'[Pp][Ee][Rr][Mm]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_lang> ::= r'[Ll][Aa][Nn][Gg]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_media_type> ::= r'[Mm][Ee][Dd][Ii][Aa]-[Tt][Yy][Pp][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fn_charset> ::= r'[Cc][Hh][Aa][Rr][Ss][Ee][Tt]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<tv_file> ::= r'[Ff][Ii][Ll][Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<tv_cdir> ::= r'[Cc][Dd][Ii][Rr]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<tv_pdir> ::= r'[Pp][Dd][Ii][Rr]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<tv_dir> ::= r'[Dd][Ii][Rr]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.5.1: os-type = "OS." os-name "=" os-kind
<tv_os> ::= r'[Oo][Ss]\.' <os_name> '=' <rtoken>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<type_val> ::= <tv_file> | <tv_cdir> | <tv_pdir> | <tv_dir> | <tv_os>  # RFC 959 3.1.1, 5.3.2
<fact_size> ::= <fn_size> '=' r'[0-9]+' ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_modify> ::= <fn_modify> '=' <time_val> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_create> ::= <fn_create> '=' <time_val> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_type> ::= <fn_type> '=' <type_val> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_unique> ::= <fn_unique> '=' <rtoken> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.5.5: the perm indicators are case independent
<pv_a> ::= r'[Aa]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_c> ::= r'[Cc]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_d> ::= r'[Dd]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_e> ::= r'[Ee]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_f> ::= r'[Ff]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_l> ::= r'[Ll]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_m> ::= r'[Mm]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_p> ::= r'[Pp]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_r> ::= r'[Rr]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<pv_w> ::= r'[Ww]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.5.5 text: the value is 'an unordered sequence of alphabetic characters' and the ten indicators are only those 'currently defined': any other letter is accepted (received only)
<pv_other> ::= r'[bghijknoqstuvxyzBGHIJKNOQSTUVXYZ]'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<perm_val> ::= <pv_a> | <pv_c> | <pv_d> | <pv_e> | <pv_f> | <pv_l> | <pv_m> | <pv_p> | <pv_r> | <pv_w> | <pv_other>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_perm> ::= <fn_perm> '=' <perm_val>* ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_lang> ::= <fn_lang> '=' <rtoken> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_media_type> ::= <fn_media_type> '=' r'[^;\r\n \xff]+' ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_charset> ::= <fn_charset> '=' <rtoken> ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_value_char> ::= <schar>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.5: os-depend-fact = <IANA OS name> "." token ; local-fact = "X." token ; value = *SCHAR
<fact_os> ::= <os_name> '.' <rtoken> '=' <fact_value_char>* ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_local> ::= r'[Xx]' '.' <rtoken> '=' <fact_value_char>* ';'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<fact_other> ::= <fact_os> | <fact_local> | <fact_unprefixed>  # [PFB-FTP-T3] see README.md
<fact_unprefixed> ::= r'(?!(?:[Ss][Ii][Zz][Ee]|[Mm][Oo][Dd][Ii][Ff][Yy]|[Cc][Rr][Ee][Aa][Tt][Ee]|[Tt][Yy][Pp][Ee]|[Uu][Nn][Ii][Qq][Uu][Ee]|[Pp][Ee][Rr][Mm]|[Ll][Aa][Nn][Gg]|[Mm][Ee][Dd][Ii][Aa]-[Tt][Yy][Pp][Ee]|[Cc][Hh][Aa][Rr][Ss][Ee][Tt])=)[A-Za-z0-9_-]+' '=' <fact_value_char>* ';'  # [PFB-FTP-T3] see README.md
where forall <x> in <fact_unprefixed>: tolerated("fact_unprefixed")  # [PFB-FTP-T3] see README.md
# <fact_other>: RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# (turn 8: the tolerance 'perm_flags' of pyftpdlib's flags T/M was removed: no session of the harness run used it; MLST/MLSD of pyftpdlib end at the first entry with a finding)
<fact> ::= <fact_size> | <fact_modify> | <fact_create> | <fact_type> | <fact_unique> | <fact_perm> | <fact_lang> | <fact_media_type> | <fact_charset> | <fact_other>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.3.1: an MLST without argument may carry an empty pathname
<mlsx_pathname_char> ::= r'[^\r\n\xff]' | '\xff\xff'  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<mlsx_pathname> ::= <mlsx_pathname_char>*  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
<mlsx_entry> ::= <fact>* ' ' <mlsx_pathname>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
where forall <m> in <mlsx_entry>: mlsx_facts_ok(<m>)
<mlst_line> ::= ' ' <mlsx_entry> <crlf>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
# RFC 3659 7.9.1: mlst-opt-resp = "MLST OPTS" [ SP 1*( factname ";" ) ] (the fixed string in any case)
<opts_resp_body> ::= r'[Mm][Ll][Ss][Tt] [Oo][Pp][Tt][Ss]' <crlf> | r'[Mm][Ll][Ss][Tt] [Oo][Pp][Tt][Ss]' ' ' <opts_resp_fact>+ <crlf>  # RFC 2389 3, 4; RFC 3659 7.9
<r200_opts_mlst> ::= '200 ' <opts_resp_body> | '200-' <opts_resp_body> <reply_mid>* '200' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<opts_resp_fact> ::= <feat_factname> ';'  # RFC 2389 3, 4; RFC 3659 7.9
<r250_mlst> ::= '250-' <reply_text> <crlf> <mlst_line>+ '250' <reply_tail>  # RFC 3659 2.3, 3.1, 4.1, 7.2, 7.5
where forall <m> in <r250_mlst>: pathnames_identical(str(<m>))  # RFC 3659 7.2: the pathname of every MLST entry is identical
# data connection payloads (RFC 959 3.1, 4.1.3; RFC 3659 7.2)
<data_file> ::= r'[\x00-\xff]+'  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# LIST data: a listing format RFC 959 leaves to the server (text lines); NLST data: a simple list of pathnames, one per line (RFC 1123 4.1.2.7)
<data_list> ::= r'[\x00-\xff]+'  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
# RFC 959 4.1.3 NLST: pathnames separated by <CRLF> or <NL>; the last one needs no terminator.
# RFC 959 3.1.1.2 (TYPE E): the EBCDIC end of line is NL (0x15) or CR (0x0D) LF (0x25); the names are bytes of the EBCDIC code
<nlst_name> ::= r'[^\r\n\x15]+'  # RFC 959 5.4
<nlst_sep> ::= '\r\n' | '\n' | '\r\x25' | '\x15'  # RFC 959 5.4
<data_nlst> ::= <nlst_name> (<nlst_sep> <nlst_name>)* <nlst_sep>?  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<mlsd_line> ::= <mlsx_entry> <crlf>  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<data_mlsd> ::= <mlsd_line>+  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2
<data_upload> ::= r'[\x20-\x7e]{1,60}' '\r\n'  # RFC 959 3.2, 3.3, 5.2, 5.4; RFC 3659 7.2

# ---------------------------------------------------------------------------
# RFC 959 section 4.2 FTP Replies: one nonterminal per reply code. Single line: code SP text CRLF.
# Multi-line: code '-' text CRLF, intermediate lines (padded: never starting with three digits),
# last line code SP text CRLF (RFC 959 4.2, C19). Codes of RFC 959 4.2.2, RFC 1123 4.1.3.4, RFC 2228 5.1/5.2, RFC 2428, RFC 2389.
# ---------------------------------------------------------------------------
# RFC 959 4.2: any other 4yz/5yz code (RFC 3659 2.4 error-response): the code is one of the codes without a rule of its own; a multi-line reply repeats its code
<err_other_code> ::= r'(?:400|401|402|403|404|405|406|407|408|409|410|411|412|413|414|415|416|417|418|419|420|422|423|424|427|428|429|430|432|433|434|435|436|437|438|439|440|441|442|443|444|445|446|447|448|449|453|454|455|456|457|458|459|460|461|462|463|464|465|466|467|468|469|470|471|472|473|474|475|476|477|478|479|480|481|482|483|484|485|486|487|488|489|490|491|492|493|494|495|496|497|498|499|505|506|507|508|509|510|511|512|513|514|515|516|517|518|519|520|523|524|525|526|527|528|529|531|538|539|540|541|542|543|544|545|546|547|548|549|556|557|558|559|560|561|562|563|564|565|566|567|568|569|570|571|572|573|574|575|576|577|578|579|580|581|582|583|584|585|586|587|588|589|590|591|592|593|594|595|596|597|598|599)'  # RFC 959 5.4
<rerr_other> ::= <err_other_code> <reply_tail> | <err_other_code> '-' <reply_text> <crlf> <reply_mid>* <err_other_code> <reply_tail>  # RFC 959 5.4
where forall <r> in <rerr_other>: err_other_ok(str(<r>))
# RFC 959 4.2.1: every defined reply code (the reaction to a request that breaks a requirement is not defined by the spec)
<rep_any_resp> ::= <r200> | <r202> | <r211> | <r212> | <r213> | <r214> | <r215_syst> | <r220> | <r221> | <r225> | <r226> | <r227> | <r229> | <r230> | <r232> | <r234> | <r235> | <r250> | <r257> | <r331> | <r332> | <r334> | <r335> | <r336> | <r350> | <r425> | <r426> | <r431> | <r450> | <r451> | <r452> | <r500> | <r501> | <r502> | <r503> | <r504> | <r521> | <r522> | <r530> | <r532> | <r533> | <r534> | <r535> | <r536> | <r537> | <r550> | <r551> | <r552> | <r553> | <r554> | <r555>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<rep_any_resp_cr> ::= <rep_any_resp> | <r_cr_echo>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
# a reply whose text echoes a line with a lone CR (RFC 854: CR is followed by LF or NUL, so it appears only in an echo of a violating request)
<r_cr_echo> ::= <echo_code> ' ' <text_unit>* <bare_cr> <cr_rest> <crlf>  # RFC 959 5.4
<echo_code> ::= r'(?:200|202|211|212|213|214|215|220|221|225|226|227|229|230|232|234|235|250|257|331|332|334|335|336|350|425|426|431|450|451|452|500|501|502|503|504|521|522|530|532|533|534|535|536|537|550|551|552|553|554|555)'  # RFC 959 5.4
<bare_cr> ::= r'\r[^\x00\n\xff]'  # RFC 959 5.4
<cr_rest> ::= r'[^\r\n\xff]'*  # RFC 959 5.4
<r120> ::= '120' <reply_tail> | '120-' <reply_text> <crlf> <reply_mid>* '120' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r200> ::= '200' <reply_tail> | '200-' <reply_text> <crlf> <reply_mid>* '200' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r202> ::= '202' <reply_tail> | '202-' <reply_text> <crlf> <reply_mid>* '202' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r212> ::= '212' <reply_tail> | '212-' <reply_text> <crlf> <reply_mid>* '212' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r214> ::= '214' <reply_tail> | '214-' <reply_text> <crlf> <reply_mid>* '214' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r220> ::= '220' <reply_tail> | '220-' <reply_text> <crlf> <reply_mid>* '220' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r221> ::= '221' <reply_tail> | '221-' <reply_text> <crlf> <reply_mid>* '221' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r225> ::= '225' <reply_tail> | '225-' <reply_text> <crlf> <reply_mid>* '225' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r226> ::= '226' <reply_tail> | '226-' <reply_text> <crlf> <reply_mid>* '226' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r230> ::= '230' <reply_tail> | '230-' <reply_text> <crlf> <reply_mid>* '230' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r232> ::= '232' <reply_tail> | '232-' <reply_text> <crlf> <reply_mid>* '232' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r234> ::= '234' <reply_tail> | '234-' <reply_text> <crlf> <reply_mid>* '234' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r235> ::= '235' <reply_tail> | '235-' <reply_text> <crlf> <reply_mid>* '235' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r250> ::= '250' <reply_tail> | '250-' <reply_text> <crlf> <reply_mid>* '250' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r331> ::= '331' <reply_tail> | '331-' <reply_text> <crlf> <reply_mid>* '331' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r332> ::= '332' <reply_tail> | '332-' <reply_text> <crlf> <reply_mid>* '332' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r334> ::= '334' <reply_tail> | '334-' <reply_text> <crlf> <reply_mid>* '334' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r335> ::= '335' <reply_tail> | '335-' <reply_text> <crlf> <reply_mid>* '335' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r336> ::= '336' <reply_tail> | '336-' <reply_text> <crlf> <reply_mid>* '336' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r350> ::= '350' <reply_tail> | '350-' <reply_text> <crlf> <reply_mid>* '350' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r421> ::= '421' <reply_tail> | '421-' <reply_text> <crlf> <reply_mid>* '421' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r425> ::= '425' <reply_tail> | '425-' <reply_text> <crlf> <reply_mid>* '425' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r426> ::= '426' <reply_tail> | '426-' <reply_text> <crlf> <reply_mid>* '426' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r431> ::= '431' <reply_tail> | '431-' <reply_text> <crlf> <reply_mid>* '431' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r450> ::= '450' <reply_tail> | '450-' <reply_text> <crlf> <reply_mid>* '450' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r451> ::= '451' <reply_tail> | '451-' <reply_text> <crlf> <reply_mid>* '451' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r452> ::= '452' <reply_tail> | '452-' <reply_text> <crlf> <reply_mid>* '452' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r500> ::= '500' <reply_tail> | '500-' <reply_text> <crlf> <reply_mid>* '500' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r501> ::= '501' <reply_tail> | '501-' <reply_text> <crlf> <reply_mid>* '501' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r502> ::= '502' <reply_tail> | '502-' <reply_text> <crlf> <reply_mid>* '502' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r503> ::= '503' <reply_tail> | '503-' <reply_text> <crlf> <reply_mid>* '503' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r504> ::= '504' <reply_tail> | '504-' <reply_text> <crlf> <reply_mid>* '504' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r521> ::= '521' <reply_tail> | '521-' <reply_text> <crlf> <reply_mid>* '521' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r530> ::= '530' <reply_tail> | '530-' <reply_text> <crlf> <reply_mid>* '530' <reply_tail> | <r530_as_503>  # [PFB-FTP-T6] see README.md
<r530_as_503> ::= <r503>  # [PFB-FTP-T6] see README.md
where forall <x> in <r530_as_503>: tolerated("reply_503_for_530")  # [PFB-FTP-T6] see README.md
<r532> ::= '532' <reply_tail> | '532-' <reply_text> <crlf> <reply_mid>* '532' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r533> ::= '533' <reply_tail> | '533-' <reply_text> <crlf> <reply_mid>* '533' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r534> ::= '534' <reply_tail> | '534-' <reply_text> <crlf> <reply_mid>* '534' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r535> ::= '535' <reply_tail> | '535-' <reply_text> <crlf> <reply_mid>* '535' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r536> ::= '536' <reply_tail> | '536-' <reply_text> <crlf> <reply_mid>* '536' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r537> ::= '537' <reply_tail> | '537-' <reply_text> <crlf> <reply_mid>* '537' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r550> ::= '550' <reply_tail> | '550-' <reply_text> <crlf> <reply_mid>* '550' <reply_tail> | <r550_as_451_553>  # [PFB-FTP-T7] see README.md
<r550_as_451_553> ::= <r451> | <r553>  # [PFB-FTP-T7] see README.md
where forall <x> in <r550_as_451_553>: tolerated("reply_451_553_for_550")  # [PFB-FTP-T7] see README.md
<r551> ::= '551' <reply_tail> | '551-' <reply_text> <crlf> <reply_mid>* '551' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r552> ::= '552' <reply_tail> | '552-' <reply_text> <crlf> <reply_mid>* '552' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r553> ::= '553' <reply_tail> | '553-' <reply_text> <crlf> <reply_mid>* '553' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r554> ::= '554' <reply_tail> | '554-' <reply_text> <crlf> <reply_mid>* '554' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT
<r555> ::= '555' <reply_tail> | '555-' <reply_text> <crlf> <reply_mid>* '555' <reply_tail>  # RFC 959 4.2 FTP Replies; RFC 854 NVT

# ============================== TODO: omissions (reasons in REPORT.md) =========================================
# TODO: RFC 959 3.1.1.3 Image type padding bits (must be zero), nearest <data_file>: every test file is byte aligned, so no padding is exchanged (todo 6).
# TODO: RFC 959 3.1.1.2 EBCDIC character translation and RFC 959 3.1.1.5 format control effects on data, nearest <type_e>: TYPE E / TYPE A T / C are negotiated, their refusal accepted and the session goes on in the same state with every transfer command; the payload rules take bytes (<data_file>, <data_list>) and the NLST names accept the EBCDIC line ends NL / CR LF (<nlst_sep>); that the bytes are the EBCDIC code of the stored text is not checked, because the grammar does not know the stored text of a file (todo 6).
# TODO: RFC 959 3.4.2 / 3.4.3 / Appendix I the commands of <state_main> inside the format states, nearest <state_fmt_bp>: (the pages of STRU P inside the blocks and compressed strings are derived: <data_bp>, <data_cp> received with a where over the page stream, <data_bp_up>, <data_cp_up> sent, <data_bp_bad>, <data_cp_bad> for the violating pages) every combination of a transmission mode and a structure has its own state (<state_fmt_b>, <state_fmt_c>, <state_fmt_r>, <state_fmt_p>, <state_fmt_br>, <state_fmt_bp>, <state_fmt_cr>, <state_fmt_cp> and the <state_fmtd_*> with a prepared data connection); records travel inside the blocks as the EOR descriptor bit (<blk_desc_data>) and the escape <cmp_escape_eor>, which <data_b> and <data_c> derive; the pages (<pg_page>) travel inside the data of the blocks / compressed strings of MODE B / C with STRU P (<data_bp>, <data_cp>). The format states (also <state_fmt_br>, <state_fmt_bp>, <state_fmt_cr>, <state_fmt_cp> since turn 5) offer the data connection setup, the transfer commands, the format changes, TYPE, NOOP, Telnet and QUIT only (the other commands do not depend on the format; a copy of the whole command set per format measured 852-1666 ms median request delay, against 289 ms with the 8 thin states and 324 ms with the 16 thin states of the combinations, limit 500 ms: todo 1 for that part).
# NOTE (turn 7): there is no state of its own for EPSV ALL (the former epsv_all, rest_all and rnto_all states) any more: EPSV ALL keeps the state it was given in (<state_main> or <state_data>, so a prepared connection stays prepared and an unprepared one stays unprepared); the restriction (RFC 2428 3: PORT, PASV, EPRT are rejected) is checked by `where restricted` on the replies of those commands in every state. USER (valid and wrong, 421) is offered in <state_rnto_data> again (T5 'u').
# TODO: RFC 5797 2.5 obsolete LPRT / LPSV (defined by RFC 1639, left out by the manifest), nearest <req_pasv> (todo 4/5).
# TODO: RFC 854 Synch with the TCP urgent notification (Urgent pointer) and ABOR/STAT during a running transfer, nearest <req_abor_ip>: the in-band bytes IAC IP IAC DM are sent ahead of ABOR and STAT; the urgent flag of TCP and a transfer that lasts is not provided by the test setup (todo 6).
# TODO: RFC 959 5.2 third-party (server to server) transfer, nearest <req_port>: exchanges with a second server (todo 2).
# TODO: RFC 959 3.3 / RFC 1123 4.1.2.12 default data port (L-1 / user port U), nearest <ex_retr_nodata_start>: needs a listener on the control connection's port (todo 6).
# TODO: RFC 4217 / RFC 8996 TLS handshake after AUTH TLS 234 and everything inside TLS (PROT P, data TLS, CCC, REIN, TLS versions), nearest <state_tls> (todo 3).
# TODO: RFC 2228 GSSAPI / Kerberos V4 security data (ADAT/MIC/CONF/ENC payload, protected 63z plaintext, data channel encapsulation), nearest <req_adat> (todo 3).
# TODO: RFC 3659 2.3 time-val precision ("MUST NOT add precision to time-vals where that precision does not exist in the underlying value"), nearest <time_val>: the precision of the file system's timestamp is not visible to the grammar; the test setup gives no way to read it (todo 6), so only the format of the received time-val (14DIGIT ["." 1*DIGIT], '.' only with digits) is checked.
# TODO: RFC 3659 5.3 APPE after REST "MUST act identically to STOR" on the stored content, nearest <ex_appe_start>: the effect is on the content of the file at the server, which the grammar cannot observe (the file system of a server is read only by later RETRs of names the grammar does not track by content); the replies of APPE and STOR after REST are modeled in <state_rest> (todo 6).
# TODO: RFC 2640 4.1 language of the reply text after LANG is not checked, nearest <req_lang>: text parts are free (<reply_text>).
# TODO: RFC 959 5.4 120 'service ready in nnn minutes': the wait for the following 220 has no bound in the spec, so no timer guards it, nearest <ex_greeting_120>.
# TODO: RFC 959 4.1.3 names in LIST replies are not reused by later requests, nearest <req_retr_any>: the LIST line format is left to the server (RFC 959 4.1.3) and no text in refs/spec defines it (todo 5); the names of MKD, NLST, MLSD/MLST, PWD and STOU replies are reused (<target_mkd>, <target_nlst>, <target_mlsd>, <target_pwd>, <target_stou>).
# TODO: RFC 2228 9 the authenticated state after ADAT 235 (needs security data of GSSAPI/Kerberos, other protocols), nearest <ex_adat_a> (todo 3).
# TODO: RFC 2428 2 EPRT delimiters that occur inside the argument, nearest <req_eprt_v4_delim>: the digits 0 1 2 7 and '.' for AF 1, the digits 1 2 and ':' for AF 2 occur in every valid argument of the test setup: the only address the client has is the loopback address (127.0.0.1 / ::1: the digits 1 2 7 and 0, and '.' / ':' are part of the address; 1 or 2 is the network protocol number), and the test setup cannot provide another one (todo 6); the digits 3 4 (AF 1) and 0 3 4 (AF 2) are delimiters with a port from FTP_ACTIVE_PORTS_ALT (55656, 55658, 55659: no digit of 0-4 and 7); every other character of 33-126 has an alternative of its own (<eprt_v4_dXX>, <eprt_v6_dXX>); vsftpd refuses every delimiter but '|' with 500, so '|' alone leads on to the data states (<req_eprt_v4>, <req_eprt_v6>).
# TODO: RFC 2640 3.1 pathname = 1*(%x01..%xFF), nearest <pathname>: the shared sent rule leaves out the plain bytes CR, LF and IAC (0xff) (and NUL): a CR is sent as CR NUL (<target_cr>), CR NUL LF (<target_cr_lf>), IAC doubled (<target_iac>); a plain CR or LF would end the command line (RFC 854 / RFC 959 5.3.1) and servers answer the first part and 500 to the rest (vsftpd, pyftpdlib, Apache), pyftpdlib hangs on NUL, CR NUL and doubled IAC.


# ============================== PARTIES (control connection layer, data connection) ==========================
class ClientNetworkParty(NetworkParty):
    """Control connection of Client. Observes the replies (the data port of 227/229) and the requests (PORT/EPRT);
    delivers every reply unchanged as sent by Server; a closing connection is not a message."""

    def _data(self):
        return self.io_instance.parties["ClientData"]

    def receive(self, message, sender):
        if message is None:
            return
        text = message.decode("latin-1")
        buf = getattr(self, "_obs", "") + text
        self._obs = buf[-512:]
        m = re.search(r"(?ms)^227[ -].*?([0-9]+),([0-9]+),([0-9]+),([0-9]+),([0-9]+),([0-9]+)", buf)
        e = re.search(r"(?ms)^229[ -].*?\((.)\1\1([0-9]+)\1\)", buf)
        if m:
            self._passive(int(m.group(5)) * 256 + int(m.group(6)))
            self._obs = ""
        elif e:
            self._passive(int(e.group(2)))
            self._obs = ""
        super().receive(text, "Server")

    def _passive(self, port):
        data = self._data()
        data.stop()
        data.set_mode(ConnectionMode.CONNECT, FTP_SERVER_IP, port)
        data.start()

    def send(self, message, recipient):
        raw = message.to_bytes(encoding="utf-8") if hasattr(message, "to_bytes") else message
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        m = re.match(r"(?i)PORT ([0-9]+),([0-9]+),([0-9]+),([0-9]+),([0-9]+),([0-9]+)\r\n", text)
        e = re.match(r"(?i)EPRT (.)1\1([0-9.]+)\1([0-9]+)\1\r\n", text)
        port = None
        if m and int(m.group(5)) < 256 and int(m.group(6)) < 256:
            port = int(m.group(5)) * 256 + int(m.group(6))
        elif e:
            port = int(e.group(3))
        if port is not None:
            data = self._data()
            data.stop()
            data.set_mode(ConnectionMode.OPEN, "0.0.0.0", port)
            data.start()
        super().send(message, recipient)


class ClientData(NetworkParty):
    """Data connection of Client: connects to the server's passive port or listens on the announced active port."""

    def __init__(self):
        super().__init__("tcp://127.0.0.1:50100", connection_mode=ConnectionMode.CONNECT)

    def set_mode(self, mode, ip, port):
        self._connection_mode = mode
        self.protocol_impl.connection_mode = mode
        self.protocol_impl.ip = ip
        self.protocol_impl.port = port

    def receive(self, message, sender):
        if message is None:
            super().receive("Data socket closed.\r\n", "SocketControlServer")
            self.rearm()
            return
        super().receive(message.decode("latin-1"), "ServerData")

    def send(self, message, recipient):
        """The server may never connect to the data port (it answered 1yz and waits): the base class would wait for the
        connection for ever and Fandango would send nothing any more. Wait a bounded time, then drop the data."""
        impl = self.protocol_impl
        deadline = time.monotonic() + 2.0
        while impl._connection is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if impl._connection is None:
            return
        super().send(message, recipient)

    def rearm_after_close(self):
        if self.connection_mode == ConnectionMode.OPEN:
            self.start()

    def rearm(self):
        """RFC 959 3.3: a PORT stays in force; Fandango listens again on the announced port after each transfer
        (from a thread of its own: the receive thread cannot join itself)."""
        if self.connection_mode == ConnectionMode.OPEN:
            def job():
                self.stop()
                self.start()
            threading.Thread(target=job, daemon=True).start()


class ServerData(NetworkParty):
    def __init__(self):
        super().__init__("tcp://127.0.0.1:50100", connection_mode=ConnectionMode.EXTERNAL)


class SocketControlClient(FandangoParty):
    """Dummy party: a message of it closes the client's end of the data connection."""

    def __init__(self):
        super().__init__(connection_mode=ConnectionMode.CONNECT)

    def send(self, message, recipient):
        data = self.io_instance.parties["ClientData"]
        data.stop()
        data.rearm_after_close()

    def start(self):
        pass

    def stop(self):
        pass


class SocketControlServer(FandangoParty):
    """Dummy party: the server closing the data connection arrives as a message of it."""

    def __init__(self):
        super().__init__(connection_mode=ConnectionMode.EXTERNAL)

    def start(self):
        pass

    def stop(self):
        pass

