# TLS 1.3 (RFC 9846) client grammar for Fandango; the driver plays Client, the server under test plays Server.
# Test-setup block: everything the test setup decides, each value from an environment variable with a default.
import os, random
TIMER_S = os.environ.get("TLS_TIMER_S", "2")                              # seconds a timer waits for a reply the spec allows but does not require
TOLERATED = os.environ.get("TLS_TOLERATED", "")                       # comma-separated names of tolerated server deviations
SERVER_NAMES = os.environ.get("TLS_SERVER_NAMES", "localhost").split(",")      # host names the server setup answers to
ALPN_PROTOCOLS = os.environ.get("TLS_ALPN_PROTOCOLS", "http/1.1,h2").split(",")  # protocol names the server setup offers
PSK_IDENTITY = os.environ.get("TLS_PSK_IDENTITY", "Client_identitySHA256")           # configured external PSK identity
PSK_KEY_HEX = os.environ.get("TLS_PSK_KEY_HEX", "0123456789abcdef" * 4)       # configured external PSK (hex), provisioned in every server's command
PSK_HASH = os.environ.get("TLS_PSK_HASH", "sha256")                           # hash (KDF) associated with the configured external PSK (RFC 9846 4.2.11)
# Fandango 1.3.2 rebuilds its whole navigator (PacketGuider._update_navigator -> PacketNavigator.with_blocked_steps) when a server refused the same step three sessions in a row: 0.1-2.5 s as a rule, but 15-70 s now and then,
# during which nothing is sent (the harness reads that as a hang: "Fandango sent nothing for 67 s ... after <ccv_badscheme_rec>"). The rebuild only prunes routes the server does not take, so it is done in a background thread and the
# new navigator is taken over at the next call; until then the old one keeps planning.
try:
    import threading as _th
    from fandango.io.navigation.selection.packet_guider import PacketGuider as _PG

    def _update_navigator_in_background(self):
        st = self.__dict__.setdefault("_tls_bg", {"thread": None, "result": None})
        if st["result"] is not None:
            self._navigator = st["result"]
            st["result"] = None
            st["thread"] = None
        blocked = self._step_refusals.blocked_steps
        if blocked != self._navigator.blocked_steps and st["thread"] is None:
            def _work(old=self._navigator, target=blocked):
                try:
                    if os.environ.get("TLS_TEST_REBUILD_S"):
                        import time as _t
                        _t.sleep(float(os.environ["TLS_TEST_REBUILD_S"]))
                    st["result"] = old.with_blocked_steps(target)
                except Exception:
                    st["thread"] = None
            st["thread"] = _th.Thread(target=_work, daemon=True)
            st["thread"].start()
        self._navigator.set_step_costs(self._step_refusals.repeat_costs())
        self._navigator.set_suspect_predecessors(self._suspect_predecessors())

    _PG._update_navigator = _update_navigator_in_background
except Exception:
    pass
CLIENT_CERT_FILE = os.environ.get("TLS_CLIENT_CERT", "/opt/certs/ec.crt")
CLIENT_KEY_FILE = os.environ.get("TLS_CLIENT_KEY", "/opt/certs/ec.key")


# ---- TLS 1.3 key schedule and record protection (Python helper code) ----
# ---- TLS 1.3 record protection / key schedule helpers (RFC 9846 sections 5, 7) ----
import hashlib, hmac, os, struct, threading

from cryptography.hazmat.primitives.asymmetric import x25519, x448, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESCCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric import padding as _padding

TICKET_STORE = {}   # ticket -> (hash name, ticket_age_add, PSK) of NewSessionTickets of earlier sessions

SUITES = {  # RFC 9846 Appendix B.4: id -> (hash name, key length, aead, tag length)
    0x1301: ("sha256", 16, "gcm", 16),
    0x1302: ("sha384", 32, "gcm", 16),
    0x1303: ("sha256", 32, "chacha", 16),
    0x1304: ("sha256", 16, "ccm", 16),
    0x1305: ("sha256", 16, "ccm", 8),
}


def hkdf_extract(h, salt, ikm):
    return hmac.new(salt if salt else b"\x00" * hashlib.new(h).digest_size, ikm, h).digest()


def hkdf_expand(h, prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:length]


def expand_label(h, secret, label, context, length):  # RFC 9846 7.1 HKDF-Expand-Label
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(h, secret, info, length)


def derive_secret(h, secret, label, transcript_hash):
    return expand_label(h, secret, label, transcript_hash, hashlib.new(h).digest_size)


class Aead:
    """One direction of record protection: traffic secret -> key/iv, 64-bit sequence number (RFC 9846 5.3)."""

    def __init__(self, suite, secret):
        h, klen, kind, tlen = SUITES[suite]
        self.h, self.kind, self.tlen = h, kind, tlen
        self.secret = secret
        self.key = expand_label(h, secret, b"key", b"", klen)
        self.iv = expand_label(h, secret, b"iv", b"", 12)
        self.seq = 0
        self.obj = {"gcm": AESGCM, "chacha": ChaCha20Poly1305,
                    "ccm": (lambda k: AESCCM(k, tag_length=tlen))}[kind](self.key)

    def nonce(self, seq):
        return bytes(a ^ b for a, b in zip(self.iv, seq.to_bytes(12, "big")))

    def seal(self, content_type, content, padding=0, seq=None):
        inner = content + bytes([content_type]) + b"\x00" * padding
        n = len(inner) + self.tlen
        aad = b"\x17\x03\x03" + struct.pack(">H", n)
        return self.obj.encrypt(self.nonce(self.seq if seq is None else seq), inner, aad)

    def open(self, body, seq=None):
        aad = b"\x17\x03\x03" + struct.pack(">H", len(body))
        return self.obj.decrypt(self.nonce(self.seq if seq is None else seq), body, aad)


def split_inner(inner):
    """TLSInnerPlaintext -> (content, content_type, padding) or None if no non-zero octet (RFC 9846 5.4)."""
    i = len(inner)
    while i > 0 and inner[i - 1] == 0:
        i -= 1
    if i == 0:
        return None
    return inner[:i - 1], inner[i - 1], len(inner) - i


GROUPS = {0x001d: "x25519", 0x001e: "x448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1"}
_CURVES = {"secp256r1": ec.SECP256R1, "secp384r1": ec.SECP384R1, "secp521r1": ec.SECP521R1}


def gen_keyshare(group):
    """Fresh key pair for a NamedGroup; returns (private, key_exchange bytes) (RFC 9846 4.2.8, RFC 7748)."""
    if group in FFDHE_GROUPS:
        p = FFDHE_P[group]
        x = int.from_bytes(os.urandom(32), "big") | (1 << 255)
        return x, pow(2, x, p).to_bytes(FFDHE_GROUPS[group] // 8, "big")
    name = GROUPS[group]
    if name == "x25519":
        p = x25519.X25519PrivateKey.generate()
        return p, p.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if name == "x448":
        p = x448.X448PrivateKey.generate()
        return p, p.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    p = ec.generate_private_key(_CURVES[name]())
    return p, p.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def shared_secret(group, priv, peer):
    if group in FFDHE_GROUPS:
        p = FFDHE_P[group]
        y = int.from_bytes(peer, "big")
        if not 1 < y < p - 1:
            raise ValueError("invalid finite-field public value")
        return pow(y, priv, p).to_bytes(FFDHE_GROUPS[group] // 8, "big")     # RFC 9846 7.4.1: left-padded to the length of p
    name = GROUPS[group]
    if name == "x25519":
        return priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
    if name == "x448":
        return priv.exchange(x448.X448PublicKey.from_public_bytes(peer))
    return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[name](), peer))


def uint16(n):
    return struct.pack(">H", n)


def uint24(n):
    return struct.pack(">I", n)[1:]


def parse_records(buf):
    """Split a byte buffer into complete (type, version, body) records; returns (records, rest)."""
    out = []
    while len(buf) >= 5:
        n = struct.unpack(">H", buf[3:5])[0]
        if len(buf) < 5 + n:
            break
        out.append((buf[0], buf[1:3], buf[5:5 + n]))
        buf = buf[5 + n:]
    return out, buf


def parse_handshakes(data):
    """Split concatenated handshake messages -> list of full messages (type, len, body); rest."""
    out = []
    while len(data) >= 4:
        n = int.from_bytes(data[1:4], "big")
        if len(data) < 4 + n:
            break
        out.append(data[:4 + n])
        data = data[4 + n:]
    return out, data


def _ext_map(data):
    """Parse an extension block (without its 2-byte length) -> dict type -> bytes (last wins); tolerant."""
    out, i = {}, 0
    while i + 4 <= len(data):
        t = struct.unpack(">H", data[i:i + 2])[0]
        n = struct.unpack(">H", data[i + 2:i + 4])[0]
        out[t] = data[i + 4:i + 4 + n]
        i += 4 + n
    return out


def _ext_order(data):
    out, i = [], 0
    while i + 4 <= len(data):
        out.append(struct.unpack(">H", data[i:i + 2])[0])
        i += 4 + struct.unpack(">H", data[i + 2:i + 4])[0]
    return out


# RFC 7919 finite-field groups (the primes are filled in by build.py from refs/spec/rfc7919.txt, Appendix A)
FFDHE_GROUPS = {0x0100: 2048, 0x0101: 3072, 0x0102: 4096, 0x0103: 6144, 0x0104: 8192}
FFDHE_P = {}


def ffdhe_y_ok(g, kex):
    """RFC 9846 4.3.8.1: 1 < Y < p - 1, Y in a field of exactly the length of p."""
    p = FFDHE_P[g]
    y = int.from_bytes(kex, "big")
    return len(kex) == FFDHE_GROUPS[g] // 8 and 1 < y < p - 1


def ffdhe_p_minus_1(g):
    return (FFDHE_P[g] - 1).to_bytes(FFDHE_GROUPS[g] // 8, "big")


def _known_psk(ident):
    """(identity, PSK, hash) for an identity the client itself provisioned: the configured external PSK or a ticket of an earlier session."""
    try:
        if PSK_KEY_HEX and ident == PSK_IDENTITY.encode():
            return (ident, bytes.fromhex(PSK_KEY_HEX), PSK_HASH)
    except Exception:
        pass
    t = TICKET_STORE.get(ident)
    if t:
        return (ident, t[2], t[0])
    return None


def parse_hello(body):
    """ClientHello/ServerHello body -> dict(random, session_id, suites|suite, exts) (tolerant, for observation only)."""
    try:
        r = {"random": body[2:34]}
        n = body[34]
        r["session_id"] = body[35:35 + n]
        i = 35 + n
        return r, i
    except Exception:
        return {}, 0


def _der(b, i):
    """DER TLV at b[i]: (tag, content start, end); lengths MUST be minimal (DER)."""
    tag = b[i]
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7f
        if k == 0 or b[j] == 0:
            raise ValueError("not DER")
        n = int.from_bytes(b[j:j + k], "big")
        j += k
        if n < 0x80:
            raise ValueError("not DER")
    return tag, j, j + n


_OID_PSS = bytes.fromhex("2a864886f70d01010a")          # 1.2.840.113549.1.1.10 RSASSA-PSS
_SHA1_ALGID = bytes.fromhex("06052b0e03021a")             # 1.3.14.3.2.26
_MGF1_SHA1_ALGID = bytes.fromhex("300d06092a864886f70d010108300906052b0e03021a0500")


def _der_strict(b, i=0, end=None, depth=0):
    """True when b[i:end] is a sequence of DER TLVs (single-octet tags, minimal definite lengths, constructed contents again DER)."""
    end = len(b) if end is None else end
    while i < end:
        if i + 2 > end or (b[i] & 0x1f) == 0x1f:
            return False
        t, s0, e0 = _der(b, i)
        if e0 > end:
            return False
        if t & 0x20 and depth < 8 and not _der_strict(b, s0, e0, depth + 1):
            return False
        i = e0
    return i == end


def _pss_params_der_ok(params):
    """RSASSA-PSS-params ::= SEQUENCE { [0] hashAlgorithm, [1] maskGenAlgorithm, [2] saltLength, [3] trailerField } in DER: minimal lengths and no field that has its DEFAULT value
    (sha1, mgf1 with sha1, 20, 1) encoded (X.690 11.5: a DEFAULT is omitted)."""
    if not params or params[0] != 0x30 or not _der_strict(params):
        return False
    _, s0, e0 = _der(params, 0)
    if e0 != len(params):
        return False
    i = s0
    while i < e0:
        t, a, b_ = _der(params, i)
        body = params[a:b_]
        if t == 0xa0 and (body == b"\x30\x09" + _SHA1_ALGID + b"\x05\x00" or body == b"\x30\x07" + _SHA1_ALGID):
            return False
        if t == 0xa1 and body == _MGF1_SHA1_ALGID:
            return False
        if t == 0xa2 and body == b"\x02\x01\x14":
            return False
        if t == 0xa3 and body == b"\x02\x01\x01":
            return False
        i = b_
    return True


def _cert_algs(cert_der):
    """(signatureAlgorithm OID content, its parameters, SubjectPublicKeyInfo algorithm OID content, its parameters) of a DER certificate."""
    _, a, _e = _der(cert_der, 0)
    tt, ta, tb = _der(cert_der, a)                         # tbsCertificate
    i = ta
    if cert_der[i] == 0xa0:
        i = _der(cert_der, i)[2]
    elems = []
    while i < tb and len(elems) < 6:
        _, _s, e = _der(cert_der, i)
        elems.append((i, e))
        i = e
    _, sa, _sb = _der(cert_der, elems[5][0])               # subjectPublicKeyInfo
    _, ka, kb = _der(cert_der, sa)                         # its AlgorithmIdentifier
    _, oa, ob = _der(cert_der, ka)
    _, ga, gb = _der(cert_der, tb)                         # signatureAlgorithm
    _, ca, cb = _der(cert_der, ga)
    return cert_der[ca:cb], cert_der[cb:gb], cert_der[oa:ob], cert_der[ob:kb]


def pss_chain_ok(certs, self_signed):
    """RFC 9846 4.3.3 (C38-C40): a certificate signed with RSASSA-PSS has DER-encoded signature parameters, and if the public key that verifies the signature
    (the next certificate's key, or the certificate's own when it is self-signed) is an RSASSA-PSS key with parameters, they are identical to the signature parameters."""
    try:
        for k, der in enumerate(certs):
            sig_oid, sig_params, _, _ = _cert_algs(der)
            if sig_oid != _OID_PSS:
                continue
            if not _pss_params_der_ok(sig_params):
                return False
            if k + 1 < len(certs):
                signer = certs[k + 1]
            elif self_signed[k]:
                signer = der
            else:
                continue
            _, _, key_oid, key_params = _cert_algs(signer)
            if key_oid == _OID_PSS and key_params and key_params != sig_params:
                return False
        return True
    except Exception:
        return False


class Session:
    """What a TLS 1.3 client has to remember about the connection: transcript, key schedule, record protection state."""

    def __init__(self):
        self.privs = {}            # (group, public) -> private key, filled by the key_share generator
        self.reset()

    def reset(self):
        self.cr_status = False
        self.phs_buf = b""         # plaintext server handshake data of a message that continues in the next record (5.1: a ServerHello / HelloRetryRequest split over records)
        self.plain_frag_kind = {}  # plaintext record body -> ("frag" | "last", handshake type)
        self.plain_frag_whole = {} # fragment of a completing plaintext record -> the whole message
        self.hrr_n = 0             # HelloRetryRequests received
        self.shs_buf = b""         # protected server handshake data of a message that continues in the next record (5.1)
        self.frag_kind = {}        # record body -> ("frag" | "last", handshake type): a record that holds only a part of one message / completes it
        self.frag_whole = {}       # fragment (plaintext) of a completing record -> the whole message, for the check from its last part
        self.client_hs_buf = b""   # plaintext handshake fragments of the client that wait for their rest (5.1)
        self.transcript = []       # handshake messages in order (HelloRetryRequest rule applied)
        self.suite = None
        self.hash = "sha256"
        self.ch_shares = {}        # group -> public bytes of the current ClientHello
        self.ch_session_id = b""
        self.hrr = False
        self.psk = None            # (identity, key) offered
        self.srv = None            # Aead for server->client records
        self.cli = None            # Aead for client->server records
        self.srv_hs = self.cli_hs = self.srv_app = self.cli_app = None
        self.master = None
        self.hs_secret = None
        self.decrypted = {}        # ciphertext body -> TLSInnerPlaintext
        self.sent_plain = {}       # ciphertext body -> TLSInnerPlaintext of what we sent
        self.rbuf = b""
        self.phase = "start"
        self.log = []
        self.client_finished_pending = False
        self.connected = False
        self.sent_pad = {}
        self.ch_ext_map = {}
        self.ch_sigalgs = set()
        self.ch_suites = b""
        self.cv_ok = {}
        self.fin_ok = {}
        self.server_cert = None
        self.hrr_suite = None
        self.ch_exts_offered = set()
        self.srv_prev = None
        self.late_hs_record = False
        self.late_hs = {}
        self.cli_early_alt = None
        self.sent_alt = {}
        self.hrr_group = b""
        self.cr_context = b""
        self.tickets = []
        self.server_hello = None
        self.exporter = None
        self.resumption = None
        self.offered_psks = []     # per offered identity: (identity, key, hash name) or None when unknown to the client
        self.psk_modes = set()     # psk_key_exchange_modes of the current ClientHello
        self.ch_groups = []        # supported_groups of the current ClientHello
        self.ch_ext_order = []
        self.psk_selected = None
        self.hrr_cookie = None
        self.kex_bad = False
        self.share_bad_accepted = False      # the ServerHello selected a group whose client share was invalid (no private key exists for it): the server accepted an invalid public value
        self.sh_has_ks = False
        self.hash_of_suite = None
        self.mfl_limit = None
        self.cr_oid_filters = False
        self.cr_sigalgs = []
        self.cr_sigalgs_cert = None
        self.cli_early = None
        self.sent_early = set()
        self.client_phs_buf = b""       # the handshake octets of the client's protected records that do not yet complete a message (a message split over records)
        self.early_accepted = False
        self.ch_sid_field = b"\x00"
        self.ch_suites_field = b""
        self.ch_ext_block = b""
        self.nst_fresh = {}
        self.pending_tickets = []
        self.ch_random = b""
        self.ch_sigalgs_cert = set()
        self.age_adds = []

    # -- helpers --
    def H(self, data=b""):
        return hashlib.new(self.hash, data).digest()

    def th(self):
        return self.H(b"".join(self.transcript))

    # -- observation of what Fandango sends --
    def on_send(self, data):
        recs, _ = parse_records(data)
        for ctype, ver, body in recs:
            if ctype == 22:
                msgs, self.client_hs_buf = parse_handshakes(self.client_hs_buf + body)
                for m in msgs:
                    self._client_handshake(m)
            elif ctype == 23 and body in self.sent_early:
                if self.cli_early is not None:
                    self.cli_early.seq += 1
                sp = split_inner(self.sent_plain[body])
                if sp and sp[1] == 22:
                    for m in parse_handshakes(sp[0])[0]:
                        self._client_handshake(m)
            elif ctype == 23 and body in self.sent_plain:
                inner = self.sent_plain[body]
                sp = split_inner(inner)
                if self.cli is not None:
                    self.cli.seq += 1
                if sp and sp[1] == 22:
                    msgs, self.client_phs_buf = parse_handshakes(self.client_phs_buf + sp[0])
                    for m in msgs:
                        self._client_handshake(m)
                if sp and sp[1] == 21:
                    pass
            elif ctype == 23 and self.cli is not None:
                self.cli.seq += 1

    def _client_handshake(self, m):
        t = m[0]
        if t == 1:
            if self.hrr:
                pass
            self.transcript.append(m)
            self._parse_ch(m[4:])
        elif t == 20 and not self.connected:  # client Finished: now the client switches to application keys
            self.transcript.append(m)
            self.connected = True
            if self.cli_app is not None:
                self.resumption = derive_secret(self.hash, self.master, b"res master", self.th())
                self.cli = Aead(self.suite, self.cli_app)
                for tm in self.pending_tickets:
                    self._store_ticket(tm)
                self.pending_tickets = []
        elif t == 24:  # KeyUpdate sent: the client write key advances (RFC 9846 4.6.3, 7.2)
            self.cli_app = expand_label(self.hash, self.cli_app, b"traffic upd", b"", hashlib.new(self.hash).digest_size)
            self.cli = Aead(self.suite, self.cli_app)
        elif not self.connected:
            self.transcript.append(m)

    def _parse_ch(self, b):
        try:
            self.ch_random = b[2:34]
            i = 34
            n = b[i]
            self.ch_sid_field = b[i:i + 1 + n]
            self.ch_session_id = b[i + 1:i + 1 + n]
            i += 1 + n
            n = struct.unpack(">H", b[i:i + 2])[0]
            self.ch_suites = b[i + 2:i + 2 + n]
            self.ch_suites_field = b[i:i + 2 + n]
            i += 2 + n
            n = b[i]
            i += 1 + n
            el = struct.unpack(">H", b[i:i + 2])[0]
            ex = _ext_map(b[i + 2:i + 2 + el])
            ks = ex.get(51, b"")
            shares, j = {}, 2
            while j + 4 <= len(ks):
                g = struct.unpack(">H", ks[j:j + 2])[0]
                kl = struct.unpack(">H", ks[j + 2:j + 4])[0]
                shares.setdefault(g, ks[j + 4:j + 4 + kl])
                j += 4 + kl
            self.ch_shares = shares
            self.ch_exts_offered = set(ex.keys())
            self.ch_ext_map = ex
            self.ch_ext_block = b[i + 2:i + 2 + el]
            self.ch_ext_order = _ext_order(b[i + 2:i + 2 + el])
            sg = ex.get(10, b"")[2:]
            self.ch_groups = [int.from_bytes(sg[j:j + 2], "big") for j in range(0, len(sg), 2)]
            self.psk_modes = set(ex.get(45, b"")[1:])
            self.offered_psks = []
            pk = ex.get(41, b"")
            if pk:
                n = int.from_bytes(pk[:2], "big")
                j = 2
                while j < 2 + n and j + 2 <= len(pk):
                    il = int.from_bytes(pk[j:j + 2], "big")
                    ident = pk[j + 2:j + 2 + il]
                    j += 2 + il + 4
                    self.offered_psks.append(_known_psk(ident))
            self.cli_early = None
            if 42 in ex and self.offered_psks and self.offered_psks[0] and not self.hrr:
                ident, key, hn = self.offered_psks[0]
                ces = derive_secret(hn, hkdf_extract(hn, b"", key), b"c e traffic", hashlib.new(hn, self.transcript[-1]).digest())
                self.cli_early = Aead(0x1301 if hn == "sha256" else 0x1302, ces)        # 4.2.10: the AEAD associated with the external PSK
                if len(self.offered_psks) > 1:       # a second identity: the early key of its PSK (a key the server does not have), for <early_app2_rec> (C67)
                    alt = os.urandom(len(key))
                    self.cli_early_alt = Aead(0x1301 if hn == "sha256" else 0x1302, derive_secret(hn, hkdf_extract(hn, b"", alt), b"c e traffic", hashlib.new(hn, self.transcript[-1]).digest()))
            sa = ex.get(13, b"")[2:]
            self.ch_sigalgs = {int.from_bytes(sa[j:j + 2], "big") for j in range(0, len(sa), 2)}
            sc = ex.get(50, b"")[2:]
            self.ch_sigalgs_cert = {int.from_bytes(sc[j:j + 2], "big") for j in range(0, len(sc), 2)}
        except Exception:
            self.ch_shares = {}

    # -- observation of what the server sends --
    def on_recv(self, data):
        self.rbuf += data
        recs, self.rbuf = parse_records(self.rbuf)
        for ctype, ver, body in recs:
            if ctype == 22 and self.srv is None:
                data = self.phs_buf + body
                msgs, rest = parse_handshakes(data)
                if not self.phs_buf and len(msgs) == 1 and not rest:
                    pass
                elif len(msgs) == 0 and data:
                    self.plain_frag_kind[body] = ("frag", data[0])
                elif len(msgs) == 1 and not rest and self.phs_buf:
                    self.plain_frag_kind[body] = ("last", msgs[0][0])
                    self.plain_frag_whole[bytes(body)] = msgs[0]
                self.phs_buf = rest
                for m in msgs:
                    self._server_handshake(m)
            elif ctype == 23 and self.srv is not None:
                try:
                    inner = self.srv.open(body)
                    self.srv.seq += 1
                except Exception:
                    # a server that keeps using its handshake write key after its Finished (observed: Mbed TLS alerts)
                    try:
                        inner = self.srv_prev.open(body)
                        self.srv_prev.seq += 1
                        self.late_hs_record = True
                        if os.environ.get("TLS_DEBUG"):
                            with open(os.environ.get("TLS_RX_LOG", "/work/dev/rx.log"), "a") as _f:
                                _f.write("LATE_HS_KEY_RECORD inner=" + inner.hex() + "\n")
                        self.decrypted[body] = None       # 4.4.4: records after the Finished MUST be protected under the application traffic key
                        self.late_hs[body] = inner        # only <salert_hskey_rec> (tolerance alert_under_handshake_key) reads it
                        continue
                    except Exception:
                        self.decrypted[body] = None
                        continue
                sp0 = split_inner(inner)
                if self.mfl_limit is not None and sp0 is not None and len(sp0[0]) > self.mfl_limit:
                    self.decrypted[body] = None       # RFC 6066 4: fragments MUST NOT exceed the negotiated maximum_fragment_length
                    continue
                self.decrypted[body] = inner
                sp = split_inner(inner)
                if sp and sp[1] == 22:
                    self._server_protected_handshake(body, sp[0])
                elif sp and sp[1] == 21:
                    pass

    def _server_protected_handshake(self, body, frag):
        """RFC 9846 5.1: a handshake message may be split over records; the pieces are reassembled in order and each complete message is processed once. A record that holds a part
        of exactly one message, or completes it, is labelled for the grammar (<X_frag_rec> / <X_last_rec>); a record of one whole message is the plain <X_rec>."""
        data = self.shs_buf + frag
        msgs, rest = parse_handshakes(data)
        if not self.shs_buf and len(msgs) == 1 and not rest:
            pass
        elif len(msgs) == 0 and data:
            self.frag_kind[body] = ("frag", data[0])
        elif len(msgs) == 1 and not rest and self.shs_buf:
            self.frag_kind[body] = ("last", msgs[0][0])
            self.frag_whole[bytes(frag)] = msgs[0]
        self.shs_buf = rest
        for m in msgs:
            self._server_handshake(m)

    def _server_handshake(self, m):
        t = m[0]
        if t == 2:
            body = m[4:]
            suite = struct.unpack(">H", body[35 + body[34]:37 + body[34]])[0]
            i = 35 + body[34] + 3
            el = struct.unpack(">H", body[i:i + 2])[0]
            ex = _ext_map(body[i + 2:i + 2 + el])
            if body[2:34] == bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"):
                # HelloRetryRequest: transcript restarts with message_hash (RFC 9846 4.4.1)
                self.hash = SUITES[suite][0]
                ch1 = self.transcript[0]
                self.transcript = [b"\xfe\x00\x00" + bytes([hashlib.new(self.hash).digest_size]) + self.H(ch1), m]
                self.suite = suite
                self.hrr_suite = suite
                self.hrr = True
                self.hrr_n += 1
                self.hrr_group = ex.get(51, b"")[:2]
                self.hrr_cookie = ex.get(44)
                return
            self.suite = suite
            self.hash = SUITES[suite][0]
            self.hash_of_suite = self.hash
            self.transcript.append(m)
            self.psk = None
            self.psk_selected = None
            if 41 in ex and len(ex[41]) == 2:
                sel = int.from_bytes(ex[41], "big")
                if sel < len(self.offered_psks) and self.offered_psks[sel]:
                    self.psk = self.offered_psks[sel][:2]
                    self.psk_selected = sel
            ks = ex.get(51, b"")
            self.sh_has_ks = 51 in ex
            ecdhe = None
            if len(ks) >= 4:
                g = struct.unpack(">H", ks[:2])[0]
                kl = struct.unpack(">H", ks[2:4])[0]
                srvpub = ks[4:4 + kl]
                mine = self.ch_shares.get(g)
                priv = self.privs.get((g, mine))
                if priv is None and mine is not None:
                    self.share_bad_accepted = True
                if priv is not None:
                    try:
                        ecdhe = shared_secret(g, priv, srvpub)
                        if not any(ecdhe):
                            self.kex_bad = True        # RFC 7748 6.1 / RFC 8422 5.11: an all-zero secret
                    except Exception:
                        self.kex_bad = True
            self._derive_handshake(ecdhe)
        elif t == 20:
            self.fin_ok[m] = hmac.compare_digest(m[4:], self.finished_verify_data(False))
            self.transcript_before_fin = self.th()
            self.transcript.append(m)
            h = self.hash
            self.cli_app = derive_secret(h, self.master, b"c ap traffic", self.th())
            self.srv_app = derive_secret(h, self.master, b"s ap traffic", self.th())
            self.exporter = derive_secret(h, self.master, b"exp master", self.th())
            self.srv_prev = self.srv
            self.srv = Aead(self.suite, self.srv_app)
        elif t == 24:  # KeyUpdate received: the server write key advances
            self.srv_app = expand_label(self.hash, self.srv_app, b"traffic upd", b"", hashlib.new(self.hash).digest_size)
            self.srv = Aead(self.suite, self.srv_app)
        elif t == 8 and not self.connected:
            mf = _ext_map(m[6:]).get(1)
            if mf is not None and len(mf) == 1 and mf == self.ch_ext_map.get(1):
                self.mfl_limit = {1: 512, 2: 1024, 3: 2048, 4: 4096}.get(mf[0])
            self.transcript.append(m)
        elif t == 11 and not self.connected:
            self.transcript.append(m)
            self.server_cert = self._first_cert(m)
        elif t == 15 and not self.connected:
            self.cv_ok[m] = self._verify_cv(m)
            self.transcript.append(m)
        elif t == 4:
            self.nst_fresh[m] = m[8:12] not in self.age_adds
            self.age_adds.append(m[8:12])
            self.tickets.append(m)
            self._store_ticket(m)
        elif t == 13:
            self.cr_context = m[5:5 + m[4]]
            try:
                exts = _ext_map(m[5 + m[4] + 2:])
                self.cr_oid_filters = len(exts.get(48, b"")) > 2
                self.cr_status = 5 in exts          # 4.4.2.1: the server's (empty) status_request asks for the client's OCSP response
                self.cr_sigalgs = _scheme_list(exts.get(13, b""))
                self.cr_sigalgs_cert = _scheme_list(exts[50]) if 50 in exts else None
            except Exception:
                pass
            self.transcript.append(m) if not self.connected else None
        elif not self.connected:
            self.transcript.append(m)

    def _store_ticket(self, m):
        """Remember a NewSessionTicket as a PSK for requests of later sessions (RFC 9846 4.6.1, 4.2.11)."""
        if self.resumption is None:       # sent before the client Finished: the resumption secret does not exist yet
            self.pending_tickets.append(m)
            return
        try:
            b = m[4:]
            age_add = b[4:8]
            nl = b[8]
            nonce = b[9:9 + nl]
            i = 9 + nl
            tl = int.from_bytes(b[i:i + 2], "big")
            ticket = b[i + 2:i + 2 + tl]
            hlen = hashlib.new(self.hash).digest_size
            psk = expand_label(self.hash, self.resumption, b"resumption", nonce, hlen)
            TICKET_STORE[ticket] = (self.hash, age_add, psk)
        except Exception:
            pass

    @staticmethod
    def _first_cert(m):
        try:
            b = m[4:]
            i = 1 + b[0] + 3
            n = int.from_bytes(b[i:i + 3], "big")
            return b[i + 3:i + 3 + n]
        except Exception:
            return None

    def _verify_cv(self, m):
        """RFC 9846 4.4.3: verify the server's CertificateVerify over the transcript up to the Certificate message; the scheme MUST be compatible with the
        end-entity key (ECDSA curve of the scheme, EdDSA variant, rsaEncryption key for rsa_pss_rsae) and MUST NOT be SHA-1 or PKCS#1 v1.5 (C35, C36, C110, C111, C263)."""
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import rsa as _rsa, ed25519 as _ed, ed448 as _ed4
            scheme = int.from_bytes(m[4:6], "big")
            sig = m[8:8 + int.from_bytes(m[6:8], "big")]
            cert = x509.load_der_x509_certificate(self.server_cert)
            pub = cert.public_key()
            content = b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" + self.th()
            if scheme in (0x0403, 0x0503, 0x0603):
                curve, h = {0x0403: ("secp256r1", _hashes.SHA256), 0x0503: ("secp384r1", _hashes.SHA384), 0x0603: ("secp521r1", _hashes.SHA512)}[scheme]
                if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != curve:
                    return False
                pub.verify(sig, content, ec.ECDSA(h()))
            elif scheme in (0x0804, 0x0805, 0x0806):
                h = {0x0804: _hashes.SHA256, 0x0805: _hashes.SHA384, 0x0806: _hashes.SHA512}[scheme]()
                if not isinstance(pub, _rsa.RSAPublicKey) or cert.public_key_algorithm_oid.dotted_string != "1.2.840.113549.1.1.1":
                    return False
                pub.verify(sig, content, _padding.PSS(mgf=_padding.MGF1(h), salt_length=h.digest_size), h)
            elif scheme in (0x0809, 0x080a, 0x080b):
                h = {0x0809: _hashes.SHA256, 0x080a: _hashes.SHA384, 0x080b: _hashes.SHA512}[scheme]()
                if not isinstance(pub, _rsa.RSAPublicKey) or cert.public_key_algorithm_oid.dotted_string != "1.2.840.113549.1.1.10":
                    return False
                pub.verify(sig, content, _padding.PSS(mgf=_padding.MGF1(h), salt_length=h.digest_size), h)
            elif scheme == 0x0807:
                if not isinstance(pub, _ed.Ed25519PublicKey):
                    return False
                pub.verify(sig, content)
            elif scheme == 0x0808:
                if not isinstance(pub, _ed4.Ed448PublicKey):
                    return False
                pub.verify(sig, content)
            else:
                return False
            return True
        except Exception:
            return False

    def _derive_handshake(self, ecdhe):
        h = self.hash
        z = b"\x00" * hashlib.new(h).digest_size
        psk = self.psk[1] if self.psk else z
        early = hkdf_extract(h, b"", psk)
        derived = derive_secret(h, early, b"derived", self.H(b""))
        self.hs_secret = hkdf_extract(h, derived, ecdhe if ecdhe is not None else z)
        t = self.th()
        self.cli_hs = derive_secret(h, self.hs_secret, b"c hs traffic", t)
        self.srv_hs = derive_secret(h, self.hs_secret, b"s hs traffic", t)
        self.master = hkdf_extract(h, derive_secret(h, self.hs_secret, b"derived", self.H(b"")), z)
        self.srv = Aead(self.suite, self.srv_hs)
        self.cli = Aead(self.suite, self.cli_hs)

    def client_cv_signature(self):
        # transcript through the client Certificate message (RFC 9846 4.4.3)
        return sign_certificate_verify(CLIENT_KEY, CLIENT_SCHEME, self.th(), False)

    # -- generators / converters --
    def finished_verify_data(self, client=True, extra=b""):
        """verify_data over the transcript so far, plus `extra`: handshake messages of the same record that precede the Finished (5.1 coalescing)."""
        base = self.cli_hs if client else self.srv_hs
        fk = expand_label(self.hash, base, b"finished", b"", hashlib.new(self.hash).digest_size)
        return hmac.new(fk, self.H(b"".join(self.transcript) + extra) if extra else self.th(), self.hash).digest()

    def encrypt_early(self, content, ctype):
        """0-RTT: protect under client_early_traffic_secret (RFC 9846 2.3, 4.2.10)."""
        if self.cli_early is None:
            return b"\x00" * (len(content) + 17)
        body = self.cli_early.seal(ctype, content)
        self.sent_plain[body] = content + bytes([ctype])
        self.sent_early.add(body)
        return body

    def encrypt_early_alt(self, content, ctype):
        """0-RTT record under the early key of the second offered PSK (4.3.10: not the first PSK)."""
        if self.cli_early_alt is None:
            return b"\x00" * (len(content) + 17)
        body = self.cli_early_alt.seal(ctype, content)
        self.sent_alt[body] = content + bytes([ctype])
        return body

    def encrypt(self, content, ctype, padding=0, seq_off=None):
        """AEAD-protect content of the given inner content type under the client write key (seq_off: a request that breaks 5.3 uses another sequence number)."""
        if self.cli is None:
            return b"\x00" * (len(content) + 17)
        body = self.cli.seal(ctype, content, padding, None if seq_off is None else self.cli.seq + seq_off)
        self.sent_plain[body] = content + bytes([ctype])
        self.sent_pad[body] = padding
        return body

    def decrypt(self, body, ctype=None):
        """TLSInnerPlaintext.content of a received record, as observed on arrival; b"" if it did not decrypt."""
        v = self.decrypted.get(body)
        if v is None:
            return b""
        sp = split_inner(v)
        if sp is None or (ctype is not None and sp[1] != ctype) or len(v) > 16385:       # 5.4: TLSInnerPlaintext of at most 2^14 + 1 octets (content, type, padding)
            return b""
        return sp[0]


def _scheme_list(d):
    """The SignatureScheme values of a SignatureSchemeList extension_data (length prefix, then 2-octet values)."""
    d = bytes(d)[2:]
    return [int.from_bytes(d[i:i + 2], "big") for i in range(0, len(d) - 1, 2)]


# ---- client authentication material (RFC 9846 4.4.3) ----
def load_client_identity(cert_file, key_file):
    """(DER certificate, private key, SignatureScheme) of the configured client certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding
    cert = x509.load_pem_x509_certificate(open(cert_file, "rb").read())
    key = load_pem_private_key(open(key_file, "rb").read(), None)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        scheme = {"secp256r1": 0x0403, "secp384r1": 0x0503, "secp521r1": 0x0603}[key.curve.name]
    else:
        scheme = 0x0804
    return cert.public_bytes(Encoding.DER), key, scheme


def sign_certificate_verify(key, scheme, transcript_hash, server):
    """CertificateVerify signature over 64 spaces + context string + 0x00 + transcript hash (RFC 9846 4.4.3)."""
    ctx = b"TLS 1.3, server CertificateVerify" if server else b"TLS 1.3, client CertificateVerify"
    content = b" " * 64 + ctx + b"\x00" + transcript_hash
    if scheme in (0x0403, 0x0503, 0x0603):
        h = {0x0403: _hashes.SHA256, 0x0503: _hashes.SHA384, 0x0603: _hashes.SHA512}[scheme]()
        return key.sign(content, ec.ECDSA(h))
    h = {0x0804: _hashes.SHA256, 0x0805: _hashes.SHA384, 0x0806: _hashes.SHA512}[scheme]()
    return key.sign(content, _padding.PSS(mgf=_padding.MGF1(h), salt_length=h.digest_size), h)


def psk_binder(hash_name, psk, truncated_ch, external=False):
    """RFC 9846 4.2.11.2: binder = HMAC(finished_key(binder_key), Hash(truncated ClientHello))."""
    hl = hashlib.new(hash_name).digest_size
    early = hkdf_extract(hash_name, b"", psk)
    binder_key = derive_secret(hash_name, early, b"ext binder" if external else b"res binder", hashlib.new(hash_name, b"").digest())
    fk = expand_label(hash_name, binder_key, b"finished", b"", hl)
    return hmac.new(fk, hashlib.new(hash_name, truncated_ch).digest(), hash_name).digest()

# RFC 7919 Appendix A: the FFDHE primes
FFDHE_P[256] = int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF', 16)   # ffdhe2048
FFDHE_P[257] = int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF', 16)   # ffdhe3072
FFDHE_P[258] = int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E655F6AFFFFFFFFFFFFFFFF', 16)   # ffdhe4096
FFDHE_P[259] = int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538CD72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CD0E40E65FFFFFFFFFFFFFFFF', 16)   # ffdhe6144
FFDHE_P[260] = int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538CD72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C8381E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF86B63142A3AB8829555B2F747C932665CB2C0F1CC01BD70229388839D2AF05E454504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC99E9E31650C1217B624816CDAD9A95F9D5B8019488D9C0A0A1FE3075A577E23183F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D0822E506A9F4614E011E2A94838FF88CD68C8BB7C5C6424CFFFFFFFFFFFFFFFF', 16)   # ffdhe8192


# ---- helpers used in rules, generators and constraints ----
def u8(n): return bytes([n])
def n8(t): return int.from_bytes(bytes(t), "big")
def n16(t): return int.from_bytes(bytes(t), "big")
def n24(t): return int.from_bytes(bytes(t), "big")
def tlen(t): return len(bytes(t))

SESS = Session()


def tolerated(name):
    return name in [x.strip() for x in TOLERATED.split(",") if x.strip()]


# ---- converters: representation of a record payload <-> its fragment field (RFC 9846 5.1, 5.2) ----
def frame16(x):
    """<payload> -> <len16><payload> (TLSPlaintext.length + fragment)."""
    b = bytes(x)
    return uint16(len(b)) + b


def unframe16(f):
    return bytes(f)[2:]


def seal_c(x, ctype):
    """<inner message> -> <len16><AEAD-protected record body> under the client write key (RFC 9846 5.2)."""
    b = SESS.encrypt(bytes(x), ctype)
    return uint16(len(b)) + b


def seal_s(x, ctype):
    return seal_c(x, ctype)


def open_s(f, ctype=None):
    """<len16><ciphertext> -> TLSInnerPlaintext.content as the party decrypted it when the record arrived."""
    body = bytes(f)[2:]
    r = SESS.decrypt(body, ctype)
    if os.environ.get("TLS_DEBUG"):
        with open(os.environ.get("TLS_RX_LOG", "/work/dev/rx.log"), "a") as fh:
            fh.write(f"OPEN ctype={ctype} len={len(body)} known={body in SESS.decrypted} -> {r[:20].hex()}\n")
    return r


def open_c(f, ctype=None):
    """<len16><ciphertext> -> content, for a record the client itself sent."""
    body = bytes(f)[2:]
    v = SESS.sent_plain.get(body)
    if v is None:
        return b""
    sp = split_inner(v + b"") if False else None
    return v[:-1] if (ctype is None or v[-1] == ctype) else b""


# ---- the party class: observes every message, keeps the key schedule, delivers messages unchanged ----
class ClientNetworkParty(NetworkParty):
    def start(self):
        SESS.reset()
        super().start()

    def send(self, message, recipient):
        data = message.to_bytes() if hasattr(message, "to_bytes") else (message if isinstance(message, bytes) else str(message).encode("latin-1"))
        try:
            SESS.on_send(data)
        except Exception as e:  # observation only
            SESS.log.append(("send-observe-error", repr(e)))
        super().send(message, recipient)

    def receive(self, message, sender):
        if message is None:  # the server closed the connection: delivered as an event message of its own
            super().receive(b"\xffTLS-CLOSED", sender)
            return
        if message is not None:
            data = message if isinstance(message, bytes) else message.encode("latin-1")
            try:
                SESS.on_recv(data)
            except Exception as e:
                SESS.log.append(("recv-observe-error", repr(e)))
            if os.environ.get("TLS_DEBUG"):
                with open(os.environ.get("TLS_RX_LOG", "/work/dev/rx.log"), "a") as f:
                    for k, v in list(SESS.decrypted.items())[-4:]:
                        sp = split_inner(v) if v else None
                        f.write(f"  inner len={len(k)} type={sp[1] if sp else None} hs={[ (m[0], len(m)) for m in parse_handshakes(sp[0])[0]] if sp and sp[1]==22 else None}\n")
                    f.write(f"RECV {len(data)} {data[:8].hex()} dec={[ (len(k), (v.hex() if v and len(v) < 40 else (v[-8:].hex() if v else v))) for k, v in SESS.decrypted.items()][-3:]} log={SESS.log[-2:]}\n")
        super().receive(message, sender)


def _mk_frag_open(kind, typ, name=None):
    def f(x):
        """A protected handshake record that holds a part of one message (kind "frag") or the part that completes it ("last"), of the given handshake type: the plaintext fragment."""
        body = bytes(x)[2:]
        if SESS.frag_kind.get(body) != (kind, typ):
            return b""
        v = SESS.decrypted.get(body)
        sp = split_inner(v) if v is not None else None
        if sp is None or sp[1] != 22 or len(v) > 16385:
            return b""
        if kind == "last" and name in ("ee", "eee"):      # the message that completes is an EncryptedExtensions with (eee) or without (ee) early_data: only that family parses
            w = SESS.frag_whole.get(bytes(sp[0]))
            try:
                if w is None or any(t == 42 for t, _ in ext_list(bytes(w)[6:])) != (name == "eee"):
                    return b""
            except Exception:
                return b""
        return sp[0]
    return f


for _k in ("frag", "last"):
    for _n, _t in (("ee", 8), ("eee", 8), ("cr", 13), ("cert", 11), ("cv", 15), ("sfin", 20), ("nst", 4)):
        globals()[f"open_hf_{_n}_{_k}_s"] = _mk_frag_open(_k, _t, _n)


HRRC_FAMILY = False      # a HelloRetryRequest with a cookie has its own part family (and state); False: one family for every HelloRetryRequest


def sh_class(w):
    """The reply class of a plaintext ServerHello-like message: "hrrc" (HelloRetryRequest random and a cookie extension), "hrr", "shp" (a pre_shared_key extension) or "sh"."""
    try:
        b = bytes(w)[4:]
        sl = b[34]
        types = {t for t, _ in ext_list(b[38 + sl:][2:])}
        if b[2:34] == bytes(HRR_RANDOM):
            return "hrrc" if (44 in types and HRRC_FAMILY) else "hrr"
        return "shp" if 41 in types else "sh"
    except Exception:
        return "sh"


def _mk_plain_frag_open(kind, cls=None):
    def f(x):
        """A plaintext handshake record that holds a part of one ServerHello / HelloRetryRequest (kind "frag") or the part that completes it ("last", of the reply class cls): the fragment."""
        body = bytes(x)[2:]
        if SESS.plain_frag_kind.get(body) != (kind, 2) or len(body) < 1:
            return b""
        if kind == "last" and cls is not None and sh_class(SESS.plain_frag_whole.get(body, b"")) != cls:
            return b""
        return body
    return f


open_shs_frag = _mk_plain_frag_open("frag")
for _c in ("sh", "shp", "hrr", "hrrc"):
    globals()[f"open_shs_{_c}_last"] = _mk_plain_frag_open("last", _c)


def sh_whole_ok(w):
    """5.1 / 4.1.3 / 4.1.4: a ServerHello, ServerHello selecting a PSK or HelloRetryRequest that arrived split over records, checked once on the whole from its last part: the checks of <sh_msg>, <shp_msg>, <hrr_msg>."""
    w = bytes(w)
    if w[0] != 2 or int.from_bytes(w[1:4], "big") != len(w) - 4:
        return False
    b = w[4:]
    sl = b[34]
    block = b[38 + sl:]
    if b[:2] != b"\x03\x03" or b[37 + sl] != 0 or len(block) < 2 or int.from_bytes(block[:2], "big") != len(block) - 2:
        return False
    if not echo_ok(bytes([sl]) + b[35:35 + sl]) or not suite_offered(b[35 + sl:37 + sl]):
        return False
    if b[2:34] == bytes(HRR_RANDOM):
        return SESS.hrr_n == 1 and hrr_ok(block)
    if b[2:34] == ch_random_now():
        return False
    return sh_ok(block) or shp_ok(block)


def frag_whole_ok(name, frag):
    """5.1: a message split over records is checked once on the whole, from its last part: the checks of the unsplit message (<ee_msg>, <cr_msg>, <cert_msg>, <cv_msg>, <sfin_msg>)."""
    if name == "sh":
        w = SESS.plain_frag_whole.get(bytes(frag))
        try:
            return w is not None and sh_whole_ok(w)
        except Exception:
            return False
    w = SESS.frag_whole.get(bytes(frag))
    if w is None:
        return False
    try:
        if name in ("ee", "eee"):      # <ee_msg> has no early_data extension, <eee_msg> has it (4.3.10: the server accepts early data): one reading each
            has42 = any(t == 42 for t, _ in ext_list(bytes(w)[6:]))
            return int.from_bytes(w[4:6], "big") == len(w) - 6 and ee_extensions_ok(w) and has42 == (name == "eee")
        if name == "cr":
            return int.from_bytes(w[5 + w[4]:7 + w[4]], "big") == len(w) - 7 - w[4] and cr_ok(w)
        if name == "cert":
            c = w[4]
            return c == 0 and int.from_bytes(w[5 + c:8 + c], "big") == len(w) - 8 - c and cert_list_valid(w[8 + c:])
        if name == "cv":
            return cv_ok(w)
        if name == "sfin":
            return fin_ok(w)
        if name == "nst":
            b = w[4:]
            i = 8
            i += 1 + b[i]
            tl = int.from_bytes(b[i:i + 2], "big")
            i += 2 + tl
            n = int.from_bytes(b[i:i + 2], "big")
            return nst_lifetime_ok(b[:4]) and tl >= 1 and len(b) == i + 2 + n and nst_ext_ok(w) and nst_fresh_age_add(w)
    except Exception:
        return False
    return False


def seal_hs_c(x): return seal_c(x, 22)
def seal_hs2_c(x):
    """The second protected Handshake record of one client message: sequence number + 1 (the party class counts the records when the message is sent)."""
    b = SESS.encrypt(bytes(x), 22, 0, 1)
    return uint16(len(b)) + b
def seal_hs_s(x): return seal_c(x, 22)
def open_hs_s(f): return open_s(f, 22)
def open_hs_c(f): return open_s(f, 22)

def seal_al_c(x): return seal_c(x, 21)
def seal_al_s(x): return seal_c(x, 21)
def open_al_s(f): return open_s(f, 21)
def open_al_c(f): return open_c(f, 21)
def seal_alh_s(x): return seal_c(x, 21)
def open_alh_s(f):
    """Server deviation alert_under_handshake_key: an alert record that the server protected with its (superseded) handshake write key after its Finished (observed on Mbed TLS)."""
    v = SESS.late_hs.get(bytes(f)[2:])
    sp = split_inner(v) if v else None
    return sp[0] if sp is not None and sp[1] == 21 and len(v) <= 16385 else b""      # 5.4: the whole TLSInnerPlaintext is at most 2^14 + 1 octets
def seal_ap_c(x): return seal_c(x, 23)
def seal_ap_s(x): return seal_c(bytes(x)[1:], 23)


def open_ap_s(f):
    """A server application_data record: b"\x17" + content. A record that is no application data (an alert, a record that did not decrypt)
    gives b"\x00", which <sapp_msg> does not derive: the record then parses as what it is."""
    body = bytes(f)[2:]
    v = SESS.decrypted.get(body)
    sp = split_inner(v) if v is not None else None
    if sp is None or sp[1] != 23 or len(v) > 16385:
        return b"\x00"
    return b"\x17" + sp[0]
def open_ap_c(f): return open_c(f, 23)

def bad_finished_verify_data():
    """A wrong verify_data of the right length for the negotiated hash (RFC 9846 4.4.4): the correct value with its first octet changed."""
    v = bytearray(SESS.finished_verify_data(True))
    v[0] ^= 0xff
    return bytes(v)


def cr_flight_ok(_msg=None):
    """The configured client certificate flight is sent only when it meets the CertificateRequest (4.5.1.2, 4.5.2):
    no oid_filters (this client recognizes none of the OIDs, so it cannot show that its certificate matches one), the CertificateVerify scheme is in signature_algorithms (C109),
    and the signature of the certificate is of a scheme in signature_algorithms_cert, or in signature_algorithms when the CertificateRequest has none (C102)."""
    if SESS.cr_oid_filters or CLIENT_SCHEME not in SESS.cr_sigalgs:
        return False
    cert_list = SESS.cr_sigalgs_cert if SESS.cr_sigalgs_cert is not None else SESS.cr_sigalgs
    return CLIENT_CERT_SIGSCHEME in cert_list


def cr_status_entry_ext():
    """4.4.2.1: the status_request entry extension (CertificateStatus ocsp(1), a minimal OCSPResponse) when the server's CertificateRequest carried status_request, else no entry extension."""
    return b"\x00\x05\x00\x09\x01\x00\x00\x05\x30\x03\x0a\x01\x06" if SESS.cr_status else b"\x00"[:0]


def cert_ctx_zero(t):
    """4.5.1: certificate_request_context of a server Certificate is zero length."""
    return n8(t) == 0


def cr_context_of_last():
    """certificate_request_context of the CertificateRequest the server sent (Certificate must echo it, 4.4.2)."""
    return SESS.cr_context


def _sig_key_ok(c, key):
    """The public key that verifies the signature of certificate c is of the type its signatureAlgorithm names (ECDSA: EC, RSA PKCS#1 / RSASSA-PSS: RSA, Ed25519 / Ed448: that EdDSA key)."""
    from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ed448
    o = c.signature_algorithm_oid.dotted_string
    if o.startswith("1.2.840.10045.4."):
        return isinstance(key, ec.EllipticCurvePublicKey)
    if o.startswith("1.2.840.113549.1.1."):
        return isinstance(key, rsa.RSAPublicKey)
    if o == "1.3.101.112":
        return isinstance(key, ed25519.Ed25519PublicKey)
    if o == "1.3.101.113":
        return isinstance(key, ed448.Ed448PublicKey)
    return True


def cert_list_valid(t):
    """4.5.1 certificate_list: non-empty for a server (C95); a sequence of CertificateEntry { cert_data<1..2^24-1>; extensions<0..2^16-1> } that fills the list exactly;
    entry extensions only those the client requested and exactly their structure (C25, C90, C96, C97); every cert_data an X.509v3 certificate (C94, C99);
    a leaf whose Key Usage, if present, has digitalSignature (C100); no certificate that needs MD5 or (unless advertised) SHA-1 to validate (C102, C103, C106)."""
    b = bytes(t)
    if not b:
        return False
    i, certs = 0, []
    while i < len(b):
        if i + 3 > len(b):
            return False
        n = int.from_bytes(b[i:i + 3], "big")
        data = b[i + 3:i + 3 + n]
        i += 3 + n
        if n < 1 or i + 2 > len(b):
            return False
        m = int.from_bytes(b[i:i + 2], "big")
        block = b[i + 2:i + 2 + m]
        i += 2 + m
        if i > len(b) or not ext_block_ok("ct", ext_list(block)):
            return False
        certs.append(data)
    if i != len(b):
        return False
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes as H
        sha1_ok = bool((SESS.ch_sigalgs | SESS.ch_sigalgs_cert) & {0x0201, 0x0203})
        certs_parsed = [x509.load_der_x509_certificate(d) for d in certs]
        if not pss_chain_ok(certs, [c.issuer == c.subject for c in certs_parsed]):         # C38-C40
            return False
        for k, data in enumerate(certs):
            c = certs_parsed[k]
            if c.version != x509.Version.v3:
                return False
            hn = c.signature_hash_algorithm
            anchor = c.issuer == c.subject          # 4.4.2.2: a self-signed trust anchor need not be validated and MAY be signed with any algorithm
            if not anchor and (isinstance(hn, (H.MD5,)) or (isinstance(hn, H.SHA1) and not sha1_ok)):
                return False
            issuer = certs_parsed[k + 1] if k + 1 < len(certs_parsed) else None
            ik = (issuer if issuer is not None else c).public_key() if (issuer is not None or c.issuer == c.subject) else None
            if ik is not None and not _sig_key_ok(c, ik):       # 4.3.3 (C35): the key that signs a certificate is of a type appropriate for its signature algorithm
                return False
            if k == 0:
                try:
                    ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
                    if not ku.digital_signature:
                        return False
                except x509.ExtensionNotFound:
                    pass
    except Exception:
        return False
    return True


# ---- client identity (test-setup block: CLIENT_CERT_FILE / CLIENT_KEY_FILE) ----
try:
    CLIENT_CERT_DER, CLIENT_KEY, CLIENT_SCHEME = load_client_identity(CLIENT_CERT_FILE, CLIENT_KEY_FILE)
except Exception:
    CLIENT_CERT_DER, CLIENT_KEY, CLIENT_SCHEME = b"\x30\x00", None, 0x0403


def _cert_sig_scheme():
    """The SignatureScheme matching the signature algorithm of the configured client certificate (0 when it has none)."""
    try:
        from cryptography import x509
        c = x509.load_pem_x509_certificate(open(CLIENT_CERT_FILE, "rb").read())
        h = c.signature_hash_algorithm.name
        if isinstance(c.public_key(), ec.EllipticCurvePublicKey):
            return {"sha256": 0x0403, "sha384": 0x0503, "sha512": 0x0603}.get(h, 0)
        return {"sha256": 0x0401, "sha384": 0x0501, "sha512": 0x0601}.get(h, 0)
    except Exception:
        return 0


CLIENT_CERT_SIGSCHEME = _cert_sig_scheme()


def _variant_client_cert(digital_signature=True, hash_name="sha256", cn="localhost"):
    """The configured client key in another certificate: Key Usage without digitalSignature (4.5.1.2 C100) or signed with SHA-1 (C102); b"\x30\x00" when it cannot be built."""
    try:
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes as H
        from cryptography.hazmat.primitives.serialization import Encoding
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.datetime(2025, 1, 1)
        b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(CLIENT_KEY.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650)))
        if not digital_signature:
            b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=True,
                                              key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        return b.sign(CLIENT_KEY, {"sha256": H.SHA256(), "sha1": H.SHA1()}[hash_name]).public_bytes(Encoding.DER)
    except Exception:
        return b"\x30\x00"


CLIENT_CERT_KU_BAD_DER = _variant_client_cert(digital_signature=False)

def client_cert_ku_bad_der():
    return CLIENT_CERT_KU_BAD_DER


CLIENT_CERT_UNTRUSTED_DER = _variant_client_cert(cn="untrusted-client")


def client_cert_untrusted_der():
    """A well-formed certificate for the configured client key that no server setup trusts (self-signed, another subject): 4.5.1.3 an unacceptable chain."""
    return CLIENT_CERT_UNTRUSTED_DER


def _enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _recode_sig_alg(der, new_alg):
    """The certificate with its signatureAlgorithm (the TBSCertificate's and the outer one) replaced by new_alg (an encoded AlgorithmIdentifier) and the DER lengths fixed: the signature value stays
    (invalid for the new algorithm, which is the point: the receiver sees a certificate that needs that algorithm to validate; cryptography refuses to sign with SHA-1 or MD5)."""
    try:
        old_alg = bytes.fromhex("300a06082a8648ce3d040302")                # ecdsa-with-SHA256
        _, a, e = _der(der, 0)
        _, ta, tb = _der(der, a)
        tbs_body = der[ta:tb]
        k = tbs_body.find(old_alg)
        outer_alg = der[tb:tb + len(old_alg)]
        if k < 0 or outer_alg != old_alg:
            return b"\x30\x00"
        tbs_body = tbs_body[:k] + new_alg + tbs_body[k + len(old_alg):]
        sig = der[tb + len(old_alg):e]
        inner = b"\x30" + _enc_len(len(tbs_body)) + tbs_body + new_alg + sig
        return b"\x30" + _enc_len(len(inner)) + inner
    except Exception:
        return b"\x30\x00"


def _issued_client_cert(issuer_cn="untrusted-issuing-ca"):
    """The configured client key in a certificate that is NOT self-signed: another issuer name, signed (ecdsa-with-SHA256) by a fresh key; b"\x30\x00" when it cannot be built."""
    try:
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes as H
        from cryptography.hazmat.primitives.asymmetric import ec as _ec
        from cryptography.hazmat.primitives.serialization import Encoding
        now = datetime.datetime(2025, 1, 1)
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])).public_key(CLIENT_KEY.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650)))
        return b.sign(_ec.generate_private_key(_ec.SECP256R1()), H.SHA256()).public_bytes(Encoding.DER)
    except Exception:
        return b"\x30\x00"


# 4.5.1.2 (C102): issuer != subject (not self-signed, not a trust anchor of the chain), signature ecdsa-with-SHA1 (the signature value stays the SHA-256 one: cryptography refuses to sign with SHA-1)
CLIENT_CERT_SHA1_DER = _recode_sig_alg(_issued_client_cert(), bytes.fromhex("300906072a8648ce3d0401"))                  # ecdsa-with-SHA1
CLIENT_CERT_MD5_DER = _recode_sig_alg(CLIENT_CERT_UNTRUSTED_DER, bytes.fromhex("300d06092a864886f70d01010405" + "00"))      # md5WithRSAEncryption


def client_cert_sha1_der():
    """4.5.1.2 (C102): a certificate that is not self-signed (issuer differs from subject) and whose signature needs SHA-1, which no CertificateRequest of this grammar's servers advertises."""
    return CLIENT_CERT_SHA1_DER


def client_cert_md5_der():
    """4.5.1.3 (C106): a certificate that needs an MD5-based signature to validate."""
    return CLIENT_CERT_MD5_DER


def ccv_scheme_listed(_msg=None):
    """4.5.2 (C109): the client's CertificateVerify algorithm is one of the CertificateRequest's signature_algorithms."""
    return CLIENT_SCHEME in SESS.cr_sigalgs


def client_cert_der():
    return CLIENT_CERT_DER


def finished_after_empty_cert():
    """4.4.4: the client Finished that follows an EMPTY Certificate in the same record: the transcript includes that Certificate (0b 000004: zero-length context, empty certificate_list)."""
    return SESS.finished_verify_data(True, b"\x0b\x00\x00\x04\x00\x00\x00\x00")


def client_cert_msg_bytes():
    """The client Certificate handshake message of <ccert_valid_msg>: the configured certificate, empty context, no entry extensions."""
    entry = uint24(len(CLIENT_CERT_DER)) + CLIENT_CERT_DER + b"\x00\x00"
    body = b"\x00" + uint24(len(entry)) + entry
    return b"\x0b" + uint24(len(body)) + body


def ccert_part(i):
    """5.1: the i-th (0 or 1) fragment of the client's valid Certificate message split over two Handshake records (the split inside the certificate_list)."""
    m = client_cert_msg_bytes()
    k = 4 + (len(m) - 4) // 2
    return m[:k] if i == 0 else m[k:]


def client_cert_wrong_der():
    """A well-formed but untrusted certificate entry body: a DER SEQUENCE the server cannot validate."""
    return b"\x30\x03\x02\x01\x01"


def client_scheme_bytes():
    return uint16(CLIENT_SCHEME)


# ---- HelloRetryRequest / second ClientHello helpers (RFC 9846 4.1.4, 4.2.2) ----
def _hrr_exts(hrr):
    b = bytes(hrr)
    i = 4 + 2 + 32
    i += 1 + b[i]
    i += 3
    n = int.from_bytes(b[i:i + 2], "big")
    return _ext_map(b[i + 2:i + 2 + n])


def hrr_group_bytes(hrr):
    ks = _hrr_exts(hrr).get(51, b"\x00\x17")
    return ks[:2]


def ch_random_bytes():
    return SESS.ch_random


def ch_sid_field():
    return SESS.ch_sid_field


def ch_suites_field():
    return SESS.ch_suites_field


def ch_ext_split_now(which):
    return ch_ext_split(uint16(len(SESS.ch_ext_block)) + SESS.ch_ext_block, which)


def ch_ext_split(chext, which):
    """The ClientHello's extension block without its key_share extension: the part before (0) or after (1) it."""
    b = bytes(chext)[2:]
    before, after, i, seen = b"", b"", 0, False
    while i + 4 <= len(b):
        n = int.from_bytes(b[i + 2:i + 4], "big")
        e = b[i:i + 4 + n]
        i += 4 + n
        if b[i - 4 - n:i - 4 - n + 2] in (b"\x00\x29", b"\x00\x2a"):
            continue                      # 4.2.2: pre_shared_key is rebuilt (updated binder) and early_data is removed in the second ClientHello
        if b[i - 4 - n:i - 4 - n + 2] == b"\x00\x33":
            seen = True
        elif seen:
            after += e
        else:
            before += e
    return before if which == 0 else after


def gen_hrr_keyshare():
    """Fresh key pair for the group the HelloRetryRequest selected (a cookie-only HelloRetryRequest: the original share is kept)."""
    if not SESS.hrr_group and SESS.ch_shares:
        return list(SESS.ch_shares.values())[0]
    g = int.from_bytes(SESS.hrr_group, "big") if SESS.hrr_group else 0x0017
    if g not in GROUPS and g not in FFDHE_GROUPS:       # an unknown group cannot be selected: hrr_ok requires it in supported_groups
        g = 0x0017
    return gen_keyshare_pub(g)


# ---- constraints on received messages: mandatory requirements of RFC 9846 only ----
def cv_ok(t):
    """4.4.3: the receiver MUST verify the CertificateVerify signature (checked when the message arrived)."""
    return SESS.cv_ok.get(bytes(t), False)


def fin_ok(t):
    """4.4.4: the recipient MUST verify verify_data (checked when the message arrived)."""
    return SESS.fin_ok.get(bytes(t), False)


def ext_types(block, skip=2):
    """Extension types of an extension block (list, in order) and whether it parses exactly."""
    b = bytes(block)[skip:]
    out, i = [], 0
    while i + 4 <= len(b):
        out.append(int.from_bytes(b[i:i + 2], "big"))
        i += 4 + int.from_bytes(b[i + 2:i + 4], "big")
    return out, i == len(b)


# ---- RFC 9846 4.2 Table 1: which extension may appear in which message; per-extension structure (4.3.x) ----
ALLOWED = {
    "sh": {43, 51, 41},                                  # ServerHello: supported_versions, key_share, pre_shared_key
    "hrr": {43, 51, 44},                                 # HelloRetryRequest: supported_versions, key_share, cookie
    "ee": {0, 1, 10, 16, 42},                            # EncryptedExtensions: server_name, max_fragment_length (RFC 6066 4), supported_groups, ALPN, early_data
    "cr": {0, 5, 13, 18, 27, 34, 47, 48, 50, 52},        # CertificateRequest: status_request, signature_algorithms(_cert), certificate_authorities, oid_filters, ...
    "ct": {5, 18, 52},                                   # CertificateEntry: status_request, SCT, transparency_info
    "nst": {42},                                         # NewSessionTicket: early_data
}
RECOGNIZED = {0, 1, 4, 5, 10, 11, 13, 16, 17, 18, 22, 23, 27, 34, 35, 41, 42, 43, 44, 45, 47, 48, 49, 50, 51, 52, 0xff01}
SERVER_NOT_ALLOWED_ANYWHERE = {45, 49}                   # psk_key_exchange_modes (4.3.9), post_handshake_auth (4.3.6): a server MUST NOT send them


def ext_list(b):
    """[(type, data)] of an extension block without its length prefix; None when it does not parse exactly."""
    b = bytes(b)
    out, i = [], 0
    while i < len(b):
        if i + 4 > len(b):
            return None
        n = int.from_bytes(b[i + 2:i + 4], "big")
        if i + 4 + n > len(b):
            return None
        out.append((int.from_bytes(b[i:i + 2], "big"), b[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def _named_list_ok(d, dup_free):
    if len(d) < 4 or int.from_bytes(d[:2], "big") != len(d) - 2 or len(d) % 2:
        return False
    gs = [d[i:i + 2] for i in range(2, len(d), 2)]
    return len(gs) == len(set(gs)) if dup_free else True


def _sigalgs_ok(d, with_deprecated_check=True):
    """4.3.3 SignatureSchemeList<2..2^16-2>; MD5, SHA-224 and DSA pairs MUST NOT be offered or negotiated."""
    if len(d) < 4 or int.from_bytes(d[:2], "big") != len(d) - 2 or len(d) % 2:
        return False
    for i in range(2, len(d), 2):
        h, sg = d[i], d[i + 1]
        if h == 3 and tolerated("sha224_in_certificate_request"):      # tolerance (<sig_scheme_sha224>): the SHA-224 pairs a default wolfSSL build lists
            continue
        if h in (1, 3) or (h <= 6 and sg == 2):
            return False
    return True


def _der_tlv(b, i):
    """One DER TLV at b[i:]: (tag, content_start, content_end) or None."""
    if i + 2 > len(b):
        return None
    t, l = b[i], b[i + 1]
    j = i + 2
    if l & 0x80:
        k = l & 0x7f
        if k == 0 or k > 3 or j + k > len(b):
            return None
        l = int.from_bytes(b[j:j + k], "big")
        j += k
    return (t, j, j + l) if j + l <= len(b) else None


def _eku_has_any(vals):
    """certificate_extension_values of an extendedKeyUsage filter: a DER ExtKeyUsageSyntax (SEQUENCE OF OBJECT IDENTIFIER), the extnValue content or the whole extension;
    True when an element is anyExtendedKeyUsage 2.5.29.37.0 (an OCTET STRING wrapper is looked through)."""
    ANY = b"\x55\x1d\x25\x00"
    def walk(b, depth):
        i = 0
        while i < len(b):
            tl = _der_tlv(b, i)
            if tl is None:
                return False
            t, s0, e0 = tl
            if t == 0x06 and b[s0:e0] == ANY:
                return True
            if t in (0x30, 0x04) and depth < 4 and walk(b[s0:e0], depth + 1):
                return True
            i = e0
        return False
    return walk(vals, 0) or (vals == ANY)


def _oid_filters_ok(d):
    """4.3.5 OIDFilter filters<0..2^16-1>; an OID MUST NOT appear twice; anyExtendedKeyUsage (2.5.29.37.0) MUST NOT be used."""
    if len(d) < 2 or int.from_bytes(d[:2], "big") != len(d) - 2:
        return False
    i, seen = 2, set()
    while i < len(d):
        ol = d[i]
        oid = d[i + 1:i + 1 + ol]
        if ol < 1 or len(oid) != ol or i + 1 + ol + 2 > len(d):
            return False
        vl = int.from_bytes(d[i + 1 + ol:i + 3 + ol], "big")
        vals = d[i + 3 + ol:i + 3 + ol + vl]
        i += 3 + ol + vl
        if i > len(d) or oid in seen:
            return False
        if oid in (b"\x55\x1d\x25", b"\x06\x03\x55\x1d\x25") and _eku_has_any(vals):      # 4.3.5: anyExtendedKeyUsage (2.5.29.37.0) MUST NOT be used in an extendedKeyUsage filter
            return False
        seen.add(oid)
    return i == len(d)


def _cas_ok(d):
    """4.3.4 DistinguishedName authorities<3..2^16-1>, each DistinguishedName opaque<1..2^16-1>."""
    if len(d) < 5 or int.from_bytes(d[:2], "big") != len(d) - 2:
        return False
    i = 2
    while i < len(d):
        if i + 2 > len(d):
            return False
        n = int.from_bytes(d[i:i + 2], "big")
        if n < 1:
            return False
        i += 2 + n
    return i == len(d)


def _cert_status_ok(d):
    """RFC 6066 8 CertificateStatus { status_type ocsp(1); OCSPResponse opaque<1..2^24-1> } exactly."""
    return len(d) >= 5 and d[0] == 1 and int.from_bytes(d[1:4], "big") == len(d) - 4 and len(d) > 4


def ext_struct_ok(kind, t, d):
    """The extension_data of a recognized extension is exactly the structure of its type: no trailing data (4.3)."""
    if t == 0:
        return d == b"" if kind == "ee" else True
    if t == 1:
        return len(d) == 1 and d[0] in (1, 2, 3, 4)
    if t == 10:
        return _named_list_ok(d, True)
    if t == 13 or t == 50:
        return _sigalgs_ok(d, t == 13)
    if t == 16:
        if len(d) < 3 or int.from_bytes(d[:2], "big") != len(d) - 2:
            return False
        i = 2
        while i < len(d):
            if d[i] == 0:
                return False
            i += 1 + d[i]
        return i == len(d)
    if t == 42:
        return d == b"" if kind == "ee" else len(d) == 4
    if t == 43:
        return d == b"\x03\x04"
    if t == 44:
        return len(d) >= 3 and int.from_bytes(d[:2], "big") == len(d) - 2
    if t == 47:
        return _cas_ok(d)
    if t == 48:
        return _oid_filters_ok(d)
    if t == 5:
        return d == b"" if kind == "cr" else _cert_status_ok(d)
    if t == 18:
        return len(d) >= 4 and int.from_bytes(d[:2], "big") == len(d) - 2
    return True


def ext_block_ok(kind, exts, offered=None):
    """RFC 9846 4.2 / 4.3 checks of the extension block of a received message (exts: list of (type, data)):
    no type twice, every recognized extension allowed in this message (illegal_parameter), every response one the client requested
    (unsupported_extension), the data of each extension exactly its structure."""
    if exts is None:
        return False
    types = [t for t, _ in exts]
    if len(types) != len(set(types)):
        return False
    off = SESS.ch_exts_offered if offered is None else offered
    for t, d in exts:
        if (t in RECOGNIZED or kind in ("sh", "hrr")) and t not in ALLOWED[kind]:      # 4.2.3: a ServerHello / HelloRetryRequest holds only what the cryptographic context and the version need, whatever the type
            return False
        if t in SERVER_NOT_ALLOWED_ANYWHERE:
            return False
        if kind in ("sh", "ee", "ct", "hrr") and t not in off and not (kind == "ee" and t == 10):      # 4.2.7: a server MAY send supported_groups unsolicited
            return False
        if t in RECOGNIZED and not ext_struct_ok(kind, t, d):
            return False
    return True


def _alpn_names(d):
    """The ProtocolName entries (length octet + name) of an offered ProtocolNameList."""
    d = bytes(d)[2:]
    out, i = [], 0
    while i < len(d):
        n = d[i]
        out.append(d[i:i + 1 + n])
        i += 1 + n
    return out


def _ee_semantics_ok(em):
    if 1 in em and em[1] != SESS.ch_ext_map.get(1):                       # RFC 6066 4: the response equals the request
        return False
    if 1 in em and (len(em[1]) != 1 or em[1][0] not in (1, 2, 3, 4)):    # RFC 6066 4: the response echoes an invalid value: the server implements the extension (it answers it) and MUST have aborted with illegal_parameter
        return False
    if 16 in em:                                                          # RFC 7301 3.1: exactly one ProtocolName, one the client offered
        d = em[16]
        if int.from_bytes(d[:2], "big") != 1 + len(d) - 3 + 0 and False:
            return False
        if len(d) < 3 or d[2] != len(d) - 3 or d[2:] not in _alpn_names(SESS.ch_ext_map.get(16, b"")):
            return False
    return True


def ee_extensions_ok(msg):
    """4.3.1 / 4.2 / 4.3.x: EncryptedExtensions."""
    exts = ext_list(bytes(msg)[6:])
    if not ext_block_ok("ee", exts):
        return False
    if any(t == 42 for t, _ in exts) and SESS.psk_selected != 0:      # 4.3.10: early_data is accepted only with the first PSK identity selected
        return False
    if any(t == 42 for t, _ in exts):         # 4.3.10 / C70: early data is accepted only if the selected version, cipher suite and ALPN protocol are those associated with the PSK
        ps = SESS.offered_psks[0] if SESS.offered_psks else None
        if ps is None or SESS.suite != (0x1301 if ps[2] == "sha256" else 0x1302) or 16 in dict(exts):      # the offer carries no ALPN (<xpske_rec>), so none may be selected; the version is 1.3 by <ext_sv>
            return False
    return _ee_semantics_ok(dict(exts))


def sh_ok(block):
    """4.1.3 ServerHello that does not select a PSK: supported_versions and key_share, a group of the client's shares (C22), a valid share."""
    exts = ext_list(bytes(block)[2:])
    if not ext_block_ok("sh", exts):
        return False
    em = dict(exts)
    return 43 in em and 51 in em and 41 not in em and _ks_group_ok(em[51])


def shp_ok(block):
    """4.3.11 / 4.3.9: ServerHello selecting a PSK: selected_identity in range, hash of the suite matches the PSK, a key exchange mode the client listed,
    key_share if and only if psk_dhe_ke."""
    exts = ext_list(bytes(block)[2:])
    if not ext_block_ok("sh", exts):
        return False
    em = dict(exts)
    if 43 not in em or 41 not in em or len(em[41]) != 2:
        return False
    sel = int.from_bytes(em[41], "big")
    if sel >= len(SESS.offered_psks):
        return False
    psk = SESS.offered_psks[sel]
    if psk is not None and SESS.hash_of_suite is not None and psk[2] != SESS.hash_of_suite:
        return False
    if 51 in em:
        return 1 in SESS.psk_modes and _ks_group_ok(em[51])
    return 0 in SESS.psk_modes


def _ks_group_ok(d):
    """4.3.8: KeyShareServerHello { KeyShareEntry server_share }: one entry, a group the client sent a share for; (after an HRR: the selected group); valid public value."""
    if len(d) < 4:
        return False
    g = int.from_bytes(d[:2], "big")
    kl = int.from_bytes(d[2:4], "big")
    if len(d) != 4 + kl or g not in SESS.ch_shares:
        return False
    if SESS.hrr and SESS.hrr_group and SESS.hrr_group != d[:2]:      # (a cookie-only HelloRetryRequest names no group)
        return False
    # (turn 6, reviewer's final decision: a ServerHello that selects the group of an INVALID client share is no violation by itself - 4.3.8.2 does not forbid sending it before the validation runs; the server must then abort (a close or an alert
    #  follows, <state_wait_ee> accepts the close). A server that goes on with an encrypted flight did use the invalid value: that flight cannot be decrypted (no shared secret exists, SESS.share_bad_accepted) and does not parse: `syntax <...>` at the first protected record.)
    return kex_ok(g, d[4:])


def kex_ok(group, kex):
    """4.3.8.2 / RFC 8422 5.11 / RFC 7748 6: the peer's public value is valid for the group: right length, a point on the curve, not an all-zero secret."""
    try:
        g = int(group) if not isinstance(group, (bytes, bytearray)) else int.from_bytes(group, "big")
        kex = bytes(kex)
        if g in FFDHE_GROUPS:
            return ffdhe_y_ok(g, kex)
        if g not in GROUPS:
            return False
        name = GROUPS[g]
        want = {"x25519": 32, "x448": 56, "secp256r1": 65, "secp384r1": 97, "secp521r1": 133}[name]
        if len(kex) != want:
            return False
        if name.startswith("secp"):
            if kex[0] != 4:
                return False
            ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[name](), kex)
            return True
        priv = SESS.privs.get((g, SESS.ch_shares.get(g)))
        if priv is None:
            return True
        return any(shared_secret(g, priv, kex))
    except Exception:
        return False


def hrr_ok(block):
    """4.1.4 / 4.3.8 / 4.3.2: HelloRetryRequest: allowed extensions; the selected_group is in the client's supported_groups and not among its shares;
    the HelloRetryRequest MUST change the ClientHello (key_share or cookie)."""
    exts = ext_list(bytes(block)[2:])
    if not ext_block_ok("hrr", exts, SESS.ch_exts_offered | {44}):
        return False
    em = dict(exts)
    if 43 not in em:
        return False
    if 51 in em:
        d = em[51]
        if len(d) != 2:
            return False
        g = int.from_bytes(d, "big")
        if g not in SESS.ch_groups or g in SESS.ch_shares:
            return False
    elif 44 not in em:
        return False                      # no change to the ClientHello: illegal_parameter (4.1.4)
    return True


def ch_random_now():
    """The random of the current ClientHello: a ServerHello.random MUST be generated independently of it (4.2.3): at least it is not a copy."""
    return SESS.ch_random


def xpsk_binder_for(hs):
    """4.3.11.2: the binder of the configured external PSK (label "ext binder") over the ClientHello up to its binders list."""
    hs = bytes(hs)
    hl = hashlib.new(PSK_HASH).digest_size
    return psk_binder(PSK_HASH, bytes.fromhex(PSK_KEY_HEX), hs[:len(hs) - (2 + 1 + hl)], True)


def early_app_for(hs, seq=0):
    """4.2.10 / 2.3: the seq-th 0-RTT record (TLSCiphertext fragment) sent in the message of the ClientHello `hs`: application data under client_early_traffic_secret of the
    configured external PSK (over this ClientHello, binders included). The plaintext is derived from the ClientHello (so the equality is stable
    under re-evaluation), its length varies with it."""
    hs = bytes(hs)
    hn = PSK_HASH
    ces = derive_secret(hn, hkdf_extract(hn, b"", bytes.fromhex(PSK_KEY_HEX)), b"c e traffic", hashlib.new(hn, hs).digest())
    d = hashlib.shake_256(b"0-RTT" + bytes([seq]) + hs).digest(130)
    pt = d[1:1 + 1 + d[0] % 128]
    a = Aead(0x1301 if hn == "sha256" else 0x1302, ces)
    body = a.seal(23, pt, 0, seq)
    SESS.sent_plain[body] = pt + b"\x17"
    SESS.sent_early.add(body)
    return body


def xpsk_binder_for_ch2(hs):
    """4.2.11.2 after a HelloRetryRequest: the binder of the configured external PSK over message_hash(ClientHello1) + HelloRetryRequest + the truncated second ClientHello."""
    hs = bytes(hs)
    hl = hashlib.new(PSK_HASH).digest_size
    return psk_binder(PSK_HASH, bytes.fromhex(PSK_KEY_HEX), b"".join(SESS.transcript) + hs[:len(hs) - (2 + 1 + hl)], True)


def xpsk_binder_for2(hs):
    """The binder of the second identity of a two-identity offer: over the ClientHello up to the binders list (2 + two binders of 1 + Hash.length octets)."""
    hs = bytes(hs)
    hl = hashlib.new(PSK_HASH).digest_size
    return psk_binder(PSK_HASH, bytes.fromhex(PSK_KEY_HEX), hs[:len(hs) - (2 + 2 * (1 + hl))], True)


def wrong_psk_identity():
    """A PSK identity the server was not provisioned with."""
    while True:
        v = bytes(random.choice(b"abcdefghijklmnopqrstuvwxyz_") for _ in range(random.randint(4, 24)))
        if v != PSK_IDENTITY.encode():
            return v


def hrr_cookie_ext_now():
    """4.3.2: the cookie extension of the HelloRetryRequest as it goes into the second ClientHello (empty when the HelloRetryRequest had none)."""
    return b"" if SESS.hrr_cookie is None else b"\x00\x2c" + uint16(len(SESS.hrr_cookie)) + SESS.hrr_cookie


def hrr_cookie_data_now():
    c = SESS.hrr_cookie or b"\x00\x01\x00"
    return c[2:] if len(c) > 2 else b"\x00"


def other_group_int():
    g = int.from_bytes(SESS.hrr_group, "big") if SESS.hrr_group else 0x0017
    return 0x001e if g != 0x001e else 0x0019


def other_group_bytes():
    return other_group_int().to_bytes(2, "big")


def gen_other_keyshare():
    return gen_keyshare_pub(other_group_int())


def hrr_group_now():
    if SESS.hrr_group:
        return SESS.hrr_group
    return (next(iter(SESS.ch_shares)) if SESS.ch_shares else 0x0017).to_bytes(2, "big")      # a cookie-only HelloRetryRequest: keep the original share


def hrr_cookie_now():
    return (SESS.hrr_cookie or b"\x00\x00\x00")


def sh_version_ok(block):
    """4.2.1: the selected version in a TLS 1.3 ServerHello is 0x0304."""
    return any(t == 43 and d == b"\x03\x04" for t, d in (ext_list(bytes(block)[2:]) or []))


def nst_ext_ok(msg):
    """4.7.1: NewSessionTicket extensions: only early_data (a 4 byte max_early_data_size); no type twice."""
    b = bytes(msg)[4:]
    i = 8
    i += 1 + b[i]
    i += 2 + int.from_bytes(b[i:i + 2], "big")
    n = int.from_bytes(b[i:i + 2], "big")
    return ext_block_ok("nst", ext_list(b[i + 2:i + 2 + n]), set())


def nst_fresh_age_add(msg):
    """4.7.1: the server MUST generate a fresh ticket_age_add for each ticket (decided when the message arrived)."""
    return SESS.nst_fresh.get(bytes(msg), True)


def suite_offered(suite):
    """4.1.3: the server's cipher_suite MUST be one of the client's offered; after a HelloRetryRequest the same one."""
    s = bytes(suite)
    o = SESS.ch_suites
    ok = any(o[i:i + 2] == s for i in range(0, len(o), 2))
    if SESS.hrr_suite is not None:
        ok = ok and int.from_bytes(s, "big") == SESS.hrr_suite
    return ok


def echo_ok(echo):
    """4.1.3: legacy_session_id_echo MUST equal the ClientHello's legacy_session_id."""
    return bytes(echo)[1:] == SESS.ch_session_id


def nst_lifetime_ok(t):
    """4.6.1: ticket_lifetime MUST NOT exceed 604800 seconds."""
    return int.from_bytes(bytes(t), "big") <= 604800


def cr_ok(msg):
    """4.3.2 CertificateRequest: zero-length context in the handshake; extensions MUST include signature_algorithms; only extensions allowed in a CertificateRequest;
    each extension exactly its structure (oid_filters: no OID twice, no anyExtendedKeyUsage)."""
    b = bytes(msg)
    ctx = b[4]
    if ctx != 0:
        return False
    exts = ext_list(b[5 + ctx + 2:])
    if not ext_block_ok("cr", exts):
        return False
    return 13 in dict(exts)


def wrong_server_name():
    """A host name that is not one of SERVER_NAMES (the server cannot know it)."""
    while True:
        n = "x" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 12)))
        if n not in SERVER_NAMES:
            return n.encode()


def wrong_alpn_name():
    while True:
        n = "p" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(2, 10)))
        if n not in ALPN_PROTOCOLS:
            return n.encode()


# ---- padded and zero-length application data (RFC 9846 5.4: padding of zero octets after the content type; zero-length records) ----
def seal_ap_c_padded(x):
    """<content><zeros> -> protected record body: the zeros after the last non-zero octet are TLSInnerPlaintext.zeros."""
    b = bytes(x)
    content = b.rstrip(b"\x00")
    pad = len(b) - len(content)
    body = SESS.encrypt(content, 23, pad)
    return uint16(len(body)) + body


def open_ap_c_padded(f):
    body = bytes(f)[2:]
    v = SESS.sent_plain.get(body)
    return v[:-1] + b"\x00" * SESS.sent_pad.get(body, 0) if v else b""


def seal_ap_c_zero(x):
    body = SESS.encrypt(b"", 23, 0)
    return uint16(len(body)) + body


def open_ap_c_zero(f):
    body = bytes(f)[2:]
    return b"\x00" if SESS.sent_plain.get(body) == b"\x17" else b""


# ---- converters of requests that break a mandatory requirement on records (RFC 9846 5.2 - 5.4) ----
def _seal_fixed(ctype, content, pad=0, seq_off=None):
    body = SESS.encrypt(content, ctype, pad, seq_off)
    return uint16(len(body)) + body


def _open_fixed(f, ctype, marker):
    v = SESS.sent_plain.get(bytes(f)[2:])
    return marker if v is not None and v[-1] == ctype else b""


def seal_ccsp_c(x): return _seal_fixed(20, b"\x01")                 # a protected change_cipher_spec record
def open_ccsp_c(f): return _open_fixed(f, 20, b"\x01")
def seal_hsempty_c(x): return _seal_fixed(22, b"")                  # a Handshake record with zero-length content
def open_hsempty_c(f): return _open_fixed(f, 22, b"\x16")
def seal_alempty_c(x): return _seal_fixed(21, b"")                  # an Alert record with zero-length content
def open_alempty_c(f): return _open_fixed(f, 21, b"\x15")
def seal_zeros_c(x): return _seal_fixed(0, b"", 3)                  # TLSInnerPlaintext that is all zeros
def open_zeros_c(f): return _open_fixed(f, 0, b"\x00")
def seal_apbad_c(x): return _seal_fixed(23, bytes(x), 0, 7)         # application data under a wrong sequence number
def open_apbad_c(f): return open_ap_c(f)


def seal_eap_c(x):
    b = SESS.encrypt_early(bytes(x), 23)
    return uint16(len(b)) + b


def open_eap_c(f):
    v = SESS.sent_plain.get(bytes(f)[2:])
    return v[:-1] if v is not None and v[-1] == 23 else b""


def seal_eap2_c(x):
    b = SESS.encrypt_early_alt(bytes(x), 23)
    return uint16(len(b)) + b


def open_eap2_c(f):
    v = SESS.sent_alt.get(bytes(f)[2:])
    return v[:-1] if v is not None and v[-1] == 23 else b""


def seal_eeoed_c(x):
    b = SESS.encrypt_early(bytes(x), 22)
    return uint16(len(b)) + b


def open_eeoed_c(f):
    v = SESS.sent_plain.get(bytes(f)[2:])
    return v[:-1] if v is not None and v[-1] == 22 else b""


def wrong_cr_context():
    return SESS.cr_context + b"\x99"


# ---- a request that refers to something of an earlier session: a ticket of an earlier connection offered as PSK (RFC 9846 4.2.11) ----
def pick_ticket_identity():
    """A ticket of an earlier session; the server was restarted since, so it cannot know it. Without one yet: a made-up value."""
    if TICKET_STORE:
        return random.choice(list(TICKET_STORE))
    return bytes(random.getrandbits(8) for _ in range(32))


def psk_obfuscated_age(identity):
    """4.2.11: obfuscated_ticket_age = age in ms + ticket_age_add (mod 2^32); the session has no clock, so the age is 0."""
    t = TICKET_STORE.get(bytes(identity))
    return t[1] if t else b"\x00\x00\x00\x00"


def psk_binder_for(hs, identity):
    """4.2.11.2: the binder over the ClientHello up to the binders list."""
    hs, ident = bytes(hs), bytes(identity)
    t = TICKET_STORE.get(ident)
    hash_name, psk = (t[0], t[2]) if t else ("sha256", b"\x00" * 32)
    hl = hashlib.new(hash_name).digest_size
    return psk_binder(hash_name, psk, hs[:len(hs) - (2 + 1 + hl)])


def _alert_must_be(_alert):
    """6.2: the alert is not the one the requirement makes mandatory for this request (the function name says which one): always a violation."""
    return False


def alert_under_handshake_key_violation(m):
    """4.4.4 / 5.2: records after the Finished are protected under the application traffic key: an alert under the handshake key breaks it (always False: the deviation is a named violation)."""
    return False


alert_must_be_unexpected_message = alert_must_be_illegal_parameter = alert_must_be_record_overflow = alert_must_be_bad_record_mac = alert_must_be_decrypt_error = _alert_must_be

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

def uint8(n): return bytes([n])
def q16(t): return int.from_bytes(bytes(t), "big") // 16
def r16(t): return int.from_bytes(bytes(t), "big") % 16
def q24(t): return int.from_bytes(bytes(t), "big") // 16
def r24(t): return int.from_bytes(bytes(t), "big") % 16
def der_n(t):
    b = bytes(t)
    if not b: return 0
    if b[0] < 0x80: return b[0]
    return int.from_bytes(b[1:1 + (b[0] & 0x7f)], "big")
def der_q(t): return der_n(t) // 16
def der_r(t): return der_n(t) % 16
def der_oidn(t): return bytes(t)[1]
LAST_PUB = {}


def gen_keyshare_pub(group):
    priv, pub = gen_keyshare(group)
    SESS.privs[(group, pub)] = priv
    LAST_PUB[group] = pub
    return pub


def last_pub(group):
    return LAST_PUB.get(group) or gen_keyshare_pub(group)


<start> ::= <state_start>

# ===================== 5.1 record layer (RFC 9846 5.1) =====================
# TLSPlaintext { ContentType type; ProtocolVersion legacy_record_version; uint16 length; opaque fragment[length]; }
<ct_change_cipher_spec> ::= b"\x14"           # 5.1 enum { change_cipher_spec(20), alert(21), handshake(22), application_data(23) }
<ct_alert> ::= b"\x15"
<ct_handshake> ::= b"\x16"
<ct_application_data> ::= b"\x17"
<rec_version_alert> ::= rb'\x03[\x00-\x04]'          # a server plaintext alert (a protocol_version alert, an alert to a bad record version) may carry the record version of the rejected ClientHello: 5.1 / E "its value MUST always be ignored" (reviewer: any record version is accepted on a plaintext alert)
<rec_version_legacy> ::= b"\x03\x03"          # 5.1 legacy_record_version MUST be 0x0303 (all but an initial ClientHello)
<rec_version_initial_ch> ::= b"\x03\x01"      # 5.1 an initial ClientHello MAY use 0x0301
<len8> ::= rb'[\x00-\xff]'                             # opaque length prefixes of the presentation language (RFC 9846 3.4)
<len16> ::= rb'[\x00-\xff]{2}'
<len24> ::= rb'[\x00-\xff]{3}'
<random32> ::= rb'[\x00-\xff]{32}'

# ===================== 4.2.2 ClientHello (sent) =====================
# struct { ProtocolVersion legacy_version = 0x0303; Random random; opaque legacy_session_id<0..32>;
#          CipherSuite cipher_suites<2..2^16-2>; opaque legacy_compression_methods<1..2^8-1>; Extension extensions<8..2^16-1>; } ClientHello
<ch_rec> ::= <ct_handshake> <ch_rec_version> <ch_rec_len> <ch_hs>
<ch_rec_version> ::= <rec_version_initial_ch> | <rec_version_legacy>
<ch_rec_len> ::= <len16>
<ch_hs> ::= b"\x01" <ch_hs_len> <ch_body>           # 4.0 HandshakeType client_hello(1)
<ch_hs_len> ::= <len24>
<ch_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <ch_extensions>
<ch_legacy_version> ::= b"\x03\x03"                  # 4.2.2 legacy_version MUST be 0x0303
<ch_random> ::= <random32>
<ch_session_id> ::= b"\x00"                         # 4.2.2 empty; the compatibility mode (a fresh 32-byte value, D.4) is <chs_rec>
<ch_sid_nonempty> ::= b"\x20" rb'[\x00-\xff]{32}'
<ch_compression> ::= b"\x01\x00"                     # 4.2.2 exactly one byte, set to zero
<ch_cipher_suites> ::= <ch_suites_len> <ch_suites_list>
<ch_suites_len> ::= <len16>
# 4.2.10 / 4.3.10: 0-RTT with an external PSK uses "the associated values provisioned along with the key": the test setup provisions the PSK with SHA-256 and no cipher suite, so the one suite
# the client offers with early_data is the one associated with the PSK (TLS_AES_128_GCM_SHA256): a narrowing built from the shared <suite_list_aes128_gcm> (a server that selects another suite cannot accept the 0-RTT data)
<ch_cipher_suites_psk0rtt> ::= <ch_suites_len_0rtt> <suite_list_aes128_gcm>
<ch_suites_len_0rtt> ::= <len16>
<ch_suites_list> ::= <suite_list_all> | <suite_list_all_scsv> | <suite_list_aes128_gcm> | <suite_list_aes256_gcm> | <suite_list_chacha20> | <suite_list_aes128_ccm> | <suite_list_aes128_ccm8>
<suite_list_all> ::= <suite_aes128_gcm_sha256> <suite_aes256_gcm_sha384> <suite_chacha20_poly1305_sha256> <suite_aes128_ccm_sha256> <suite_aes128_ccm8_sha256>
<suite_list_all_scsv> ::= <suite_list_all> <suite_empty_renegotiation_info_scsv>          # RFC 5746 3.3 signalling value (TLS 1.2 and earlier); a TLS 1.3 server ignores it
<suite_empty_renegotiation_info_scsv> ::= b"\x00\xff"
<suite_list_aes128_gcm> ::= <suite_aes128_gcm_sha256>      # one suite only: the server must pick it or refuse
<suite_list_aes256_gcm> ::= <suite_aes256_gcm_sha384>
<suite_list_chacha20> ::= <suite_chacha20_poly1305_sha256>
<suite_list_aes128_ccm> ::= <suite_aes128_ccm_sha256>
<suite_list_aes128_ccm8> ::= <suite_aes128_ccm8_sha256>
<suite_aes128_gcm_sha256> ::= b"\x13\x01"            # B.4 TLS_AES_128_GCM_SHA256
<suite_aes256_gcm_sha384> ::= b"\x13\x02"            # TLS_AES_256_GCM_SHA384
<suite_chacha20_poly1305_sha256> ::= b"\x13\x03"     # TLS_CHACHA20_POLY1305_SHA256
<suite_aes128_ccm_sha256> ::= b"\x13\x04"            # TLS_AES_128_CCM_SHA256
<suite_aes128_ccm8_sha256> ::= b"\x13\x05"           # TLS_AES_128_CCM_8_SHA256

# extensions (4.2): mandatory core + at most one further extension (features are combined only where the spec combines them)
<ch_extensions> ::= <ch_ext_len> <ch_ext_core> <ch_ext_more>?
<ch_ext_len> ::= <len16>
<ch_ext_core> ::= <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_groups_and_shares>
<ch_ext_more> ::= <ch_ext_sni> | <ch_ext_alpn> | <ch_ext_alpn_two> | <ch_ext_certificate_authorities_two> | <ch_ext_session_ticket_data> | <ch_ext_max_fragment_length> | <ch_ext_post_handshake_auth> | <ch_ext_status_request> | <ch_ext_status_request_ids> | <ch_ext_status_request_exts> | <ch_ext_psk_kex_modes> | <ch_ext_signature_algorithms_cert> | <ch_ext_certificate_authorities> | <ch_ext_extended_master_secret> | <ch_ext_encrypt_then_mac> | <ch_ext_session_ticket> | <ch_ext_renegotiation_info> | <ch_ext_unknown>

# one generic length rule for every ClientHello extension: Extension { ExtensionType extension_type; opaque extension_data<0..2^16-1>; }
<ch_ext_supported_versions> ::= <et_supported_versions> <ext_len> <sv_list_len> <sv_list>
<sv_list> ::= <sv_tls13> | <sv_grease> <sv_tls13> | <sv_tls13> <sv_grease> | <sv_tls13> <sv_tls12>      # 4.3.1: unknown versions are ignored, the server selects a listed version (0x0304 first: preferred)
<sv_grease> ::= b"\x7a\x7a"
<sv_list_len> ::= <len8>
<sv_tls12> ::= b"\x03\x03"                           # 4.2.1: the value of the older version a server may select instead (the list [0x0304, 0x0303] is a TLS 1.3 offer; a server that prefers 1.3 selects 0x0304, the TLS 1.2 flow itself is not derived: manifest)
<sv_tls13> ::= b"\x03\x04"                           # 4.2.1 TLS 1.3
<ch_ext_signature_algorithms> ::= <et_signature_algorithms> <ext_len> <sig_list_len> <sig_list>
<sig_list_len> ::= <len16>
# rsa_pkcs1_* (valid only for certificate signatures) are offered in signature_algorithms_cert and, with the SHA-1 schemes last, in <sig_list_legacy_last>: the client verifies the signatures of the chain it receives (cert_list_valid)
<sig_list> ::= <sig_list_default> | <sig_list_ecdsa> | <sig_list_rsa_pss> | <sig_list_eddsa> | <sig_list_ecdsa_p384> | <sig_list_ecdsa_p521> | <sig_list_legacy_last> | <sig_list_pss_pss> | <sig_list_private_use>
<sig_list_default> ::= <sig_ecdsa_secp256r1_sha256> <sig_ecdsa_secp384r1_sha384> <sig_rsa_pss_rsae_sha256> <sig_rsa_pss_rsae_sha384> <sig_ed25519>
<sig_list_ecdsa> ::= <sig_ecdsa_secp256r1_sha256>
<sig_list_ecdsa_p384> ::= <sig_ecdsa_secp384r1_sha384>
<sig_list_ecdsa_p521> ::= <sig_ecdsa_secp521r1_sha512>
<sig_list_rsa_pss> ::= <sig_rsa_pss_rsae_sha256> <sig_rsa_pss_rsae_sha384> <sig_rsa_pss_rsae_sha512>
<sig_list_eddsa> ::= <sig_ed25519> <sig_ed448>
<sig_list_rsa_pkcs1> ::= <sig_rsa_pkcs1_sha256> <sig_rsa_pkcs1_sha384> <sig_rsa_pkcs1_sha512>
<sig_list_legacy_last> ::= <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> <sig_rsa_pkcs1_sha256> <sig_rsa_pkcs1_sha1> <sig_ecdsa_sha1>     # 4.2.3: legacy SHA-1 schemes at lowest priority (last)
<sig_list_private_use> ::= <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> <sig_private_use>     # 4.2.3: private_use(0xFE00..0xFFFF) is an unknown value the server skips
<sig_private_use> ::= rb'[\xfe\xff][\x00-\xff]'
<sig_list_pss_pss> ::= <sig_rsa_pss_rsae_sha256> <sig_rsa_pss_pss_sha256> <sig_rsa_pss_pss_sha384> <sig_rsa_pss_pss_sha512> <sig_ecdsa_secp256r1_sha256>
<sig_rsa_pkcs1_sha1> ::= b"\x02\x01"
<sig_ecdsa_sha1> ::= b"\x02\x03"
<sig_rsa_pss_pss_sha256> ::= b"\x08\x09"
<sig_rsa_pss_pss_sha384> ::= b"\x08\x0a"
<sig_rsa_pss_pss_sha512> ::= b"\x08\x0b"
<sig_rsa_pkcs1_sha256> ::= b"\x04\x01"               # 4.2.3 SignatureScheme
<sig_rsa_pkcs1_sha384> ::= b"\x05\x01"
<sig_rsa_pkcs1_sha512> ::= b"\x06\x01"
<sig_ecdsa_secp256r1_sha256> ::= b"\x04\x03"
<sig_ecdsa_secp384r1_sha384> ::= b"\x05\x03"
<sig_ecdsa_secp521r1_sha512> ::= b"\x06\x03"
<sig_rsa_pss_rsae_sha256> ::= b"\x08\x04"
<sig_rsa_pss_rsae_sha384> ::= b"\x08\x05"
<sig_rsa_pss_rsae_sha512> ::= b"\x08\x06"
<sig_ed25519> ::= b"\x08\x07"
<sig_ed448> ::= b"\x08\x08"

# 4.2.7 supported_groups + 4.2.8 key_share, coupled (C51: shares are in supported_groups, same order)
<ch_groups_and_shares> ::= <grp_x25519> | <grp_secp256r1> | <grp_secp384r1> | <grp_secp521r1> | <grp_x448> | <grp_x25519_secp256r1_both_shares> | <grp_many_x25519_share> | <grp_hrr_empty_shares> | <grp_ffdhe2048> | <grp_ffdhe3072> | <grp_ffdhe4096> | <grp_ffdhe6144> | <grp_mixed_x25519_share>
<grp_x25519> ::= <ch_ext_supported_groups_x25519> <ch_ext_key_share_x25519>
<grp_secp256r1> ::= <ch_ext_supported_groups_secp256r1> <ch_ext_key_share_secp256r1>
<grp_secp384r1> ::= <ch_ext_supported_groups_secp384r1> <ch_ext_key_share_secp384r1>
<grp_secp521r1> ::= <ch_ext_supported_groups_secp521r1> <ch_ext_key_share_secp521r1>
<grp_x448> ::= <ch_ext_supported_groups_x448> <ch_ext_key_share_x448>
<grp_x25519_secp256r1_both_shares> ::= <ch_ext_supported_groups_x25519_secp256r1> <ch_ext_key_share_x25519_secp256r1>
<grp_many_x25519_share> ::= <ch_ext_supported_groups_many> <ch_ext_key_share_x25519>
<grp_hrr_empty_shares> ::= <ch_ext_supported_groups_secp256r1_x25519> <ch_ext_key_share_empty>

<ch_ext_supported_groups_x25519> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519>
<ch_ext_supported_groups_secp256r1> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_secp256r1>
<ch_ext_supported_groups_secp384r1> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_secp384r1>
<ch_ext_supported_groups_secp521r1> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_secp521r1>
<ch_ext_supported_groups_x448> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x448>
<ch_ext_supported_groups_x25519_secp256r1> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519> <named_group_secp256r1>
<ch_ext_supported_groups_secp256r1_x25519> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_secp256r1> <named_group_x25519>
<ch_ext_supported_groups_many> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519> <named_group_secp256r1> <named_group_secp384r1> <named_group_secp521r1> <named_group_x448>
<sg_list_len> ::= <len16>
<named_group_x25519> ::= b"\x00\x1d"                 # 4.2.7 NamedGroup
<named_group_secp256r1> ::= b"\x00\x17"
<named_group_secp384r1> ::= b"\x00\x18"
<named_group_secp521r1> ::= b"\x00\x19"
<named_group_x448> ::= b"\x00\x1e"
<ch_ext_key_share_x25519> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_x25519>
<ch_ext_key_share_secp256r1> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_secp256r1>
<ch_ext_key_share_secp384r1> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_secp384r1>
<ch_ext_key_share_secp521r1> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_secp521r1>
<ch_ext_key_share_x448> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_x448>
<ch_ext_key_share_x25519_secp256r1> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_x25519> <ks_entry_secp256r1>
<ch_ext_key_share_empty> ::= <et_key_share> <ext_len> <ks_list_len>      # 4.2.8 client_shares MAY be empty to ask for a HelloRetryRequest
<ks_list_len> ::= <len16>
# KeyShareEntry { NamedGroup group; opaque key_exchange<1..2^16-1>; }; key pairs are generated independently per entry (C54)
<ks_entry_x25519> ::= <named_group_x25519> <ks_key_len_x25519> <ks_key_x25519>
<ks_entry_secp256r1> ::= <named_group_secp256r1> <ks_key_len_secp256r1> <ks_key_secp256r1>
<ks_entry_secp384r1> ::= <named_group_secp384r1> <ks_key_len_secp384r1> <ks_key_secp384r1>
<ks_entry_secp521r1> ::= <named_group_secp521r1> <ks_key_len_secp521r1> <ks_key_secp521r1>
<ks_entry_x448> ::= <named_group_x448> <ks_key_len_x448> <ks_key_x448>
<ks_key_len_x25519> ::= b"\x00\x20"                  # RFC 7748: 32-byte u coordinate
<ks_key_len_x448> ::= b"\x00\x38"                    # 56 bytes
<ks_key_len_secp256r1> ::= b"\x00\x41"               # RFC 9846 4.2.8.2 uncompressed point 1+2*32
<ks_key_len_secp384r1> ::= b"\x00\x61"               # 1+2*48
<ks_key_len_secp521r1> ::= b"\x00\x85"               # 1+2*66
<ks_key_x25519> ::= rb'[\x00-\xff]{32}' := gen_keyshare_pub(0x001d)
<ks_key_x448> ::= rb'[\x00-\xff]{56}' := gen_keyshare_pub(0x001e)
<ks_key_secp256r1> ::= rb'[\x00-\xff]{65}' := gen_keyshare_pub(0x0017)
<ks_key_secp384r1> ::= rb'[\x00-\xff]{97}' := gen_keyshare_pub(0x0018)
<ks_key_secp521r1> ::= rb'[\x00-\xff]{133}' := gen_keyshare_pub(0x0019)

# further extensions
<et_server_name> ::= b"\x00\x00"                     # 4.2 ExtensionType registry
<et_max_fragment_length> ::= b"\x00\x01"
<et_status_request> ::= b"\x00\x05"
<et_supported_groups> ::= b"\x00\x0a"
<et_ec_point_formats> ::= b"\x00\x0b"
<et_signature_algorithms> ::= b"\x00\x0d"
<et_alpn> ::= b"\x00\x10"
<et_encrypt_then_mac> ::= b"\x00\x16"
<et_extended_master_secret> ::= b"\x00\x17"
<et_session_ticket> ::= b"\x00\x23"
<et_pre_shared_key> ::= b"\x00\x29"
<et_early_data> ::= b"\x00\x2a"
<et_supported_versions> ::= b"\x00\x2b"
<et_cookie> ::= b"\x00\x2c"
<et_psk_key_exchange_modes> ::= b"\x00\x2d"
<et_certificate_authorities> ::= b"\x00\x2f"
<et_post_handshake_auth> ::= b"\x00\x31"
<et_signature_algorithms_cert> ::= b"\x00\x32"
<et_key_share> ::= b"\x00\x33"
<et_renegotiation_info> ::= b"\xff\x01"
<et_unknown> ::= b"\xfa\xfa"                         # an unregistered type (RFC 9846 4.2: unknown extensions are ignored)

# server_name (RFC 6066 3): ServerNameList<1..2^16-1>, ServerName { NameType name_type(host_name = 0); HostName<1..2^16-1> }
<ch_ext_sni> ::= <et_server_name> <ext_len> <sni_list_len> <sni_name_type_host_name> <sni_host_len> <sni_host_name>
<sni_list_len> ::= <len16>
<sni_name_type_host_name> ::= b"\x00"
<sni_host_len> ::= <len16>
<sni_host_name> ::= rb'[\x00-\xff]+' := random.choice(SERVER_NAMES).encode()
# values the server checks against its configuration are sent by two kinds of requests: only the configured value (above), or only a wrong one
<ch_ext_sni_wrong> ::= <et_server_name> <ext_len> <sni_list_len_wrong> <sni_name_type_host_name> <sni_host_len_wrong> <sni_host_name_wrong>
<sni_list_len_wrong> ::= <len16>
<sni_host_len_wrong> ::= <len16>
<sni_host_name_wrong> ::= rb'[a-z]+' := wrong_server_name()
<ch_ext_alpn_wrong> ::= <et_alpn> <ext_len> <alpn_list_len_wrong> <alpn_name_len_wrong> <alpn_name_wrong>
<alpn_list_len_wrong> ::= <len16>
<alpn_name_len_wrong> ::= <len8>
<alpn_name_wrong> ::= rb'[a-z0-9/.]+' := wrong_alpn_name()
# application_layer_protocol_negotiation (RFC 7301 3.1): ProtocolNameList<2..2^16-1>, ProtocolName<1..2^8-1>
<ch_ext_alpn> ::= <et_alpn> <ext_len> <alpn_list_len> <alpn_name_len> <alpn_name>
<alpn_list_len> ::= <len16>
<alpn_name_len> ::= <len8>
<alpn_name> ::= rb'[\x00-\xff]+' := random.choice(ALPN_PROTOCOLS).encode()
# max_fragment_length (RFC 6066 4): enum { 2^9(1), 2^10(2), 2^11(3), 2^12(4) }
<ch_ext_max_fragment_length> ::= <et_max_fragment_length> <ext_len> <mfl_value>
# RFC 6066 4: 2^9 is offered by its own request (<mfl512_rec>, grammar3.in): a server then splits its handshake messages over records (RFC 9846 5.1; <X_frag_rec> / <X_last_rec> in the wait states) and, with a
# large key share (ffdhe4096 and up), its plaintext ServerHello too, which is not derived: so 2^9 is only combined with the small x25519 / secp256r1 shares
# TODO: RFC 6066 4 / RFC 9846 5.1: <mfl_512> is not combined with ffdhe key shares of 4096 bits and more (the ServerHello then no longer fits one record: a plaintext ServerHello split over records is not derived, see the omissions block, nearest nonterminal <sh_rec>)
<mfl_value> ::= <mfl_1024> | <mfl_2048> | <mfl_4096>
<mfl_512> ::= b"\x01"
<mfl_1024> ::= b"\x02"
<mfl_2048> ::= b"\x03"
<mfl_4096> ::= b"\x04"
# status_request (RFC 6066 8): CertificateStatusRequest { status_type ocsp(1); OCSPStatusRequest { responder_id_list<0..2^16-1>; request_extensions<0..2^16-1> } }
<ch_ext_status_request> ::= <et_status_request> <ext_len> <status_type_ocsp> <ocsp_responder_ids_len> <ocsp_request_exts_len>
<status_type_ocsp> ::= b"\x01"
<ocsp_responder_ids_len> ::= b"\x00\x00"
<ocsp_request_exts_len> ::= b"\x00\x00"
<ch_ext_status_request_ids> ::= <et_status_request> <ext_len> <status_type_ocsp> b"\x00\x06\x00\x04\xa2\x02\x04\x00" <ocsp_request_exts_len>        # one ResponderID (byKey)
<ch_ext_status_request_exts> ::= <et_status_request> <ext_len> <status_type_ocsp> <ocsp_responder_ids_len> b"\x00\x02\x30\x00"       # request_extensions: an empty DER Extensions
where forall <e> in <ch_ext_status_request_ids>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_status_request_exts>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
# post_handshake_auth (4.2.6): empty
<ch_ext_post_handshake_auth> ::= <et_post_handshake_auth> <ext_len>
# psk_key_exchange_modes (4.2.9): PskKeyExchangeMode ke_modes<1..255>
<ch_ext_psk_kex_modes> ::= <et_psk_key_exchange_modes> <ext_len> <kex_modes_len> <kex_modes>
<kex_modes_len> ::= <len8>
<kex_modes> ::= <psk_dhe_ke> | <psk_ke> <psk_dhe_ke> | <psk_dhe_ke> <psk_ke>      # with a key_share in the same ClientHello psk_dhe_ke is listed (4.3.8: no KeyShareEntry with psk_ke alone)
<ch_ext_psk_kex_modes_ke> ::= <et_psk_key_exchange_modes> <ext_len> <kex_modes_len> <psk_ke>
<ch_ext_psk_kex_modes_dhe> ::= <et_psk_key_exchange_modes> <ext_len> <kex_modes_len> <psk_dhe_ke>
<ch_ext_psk_kex_modes_both> ::= <et_psk_key_exchange_modes> <ext_len> <kex_modes_len> <psk_ke> <psk_dhe_ke> | <et_psk_key_exchange_modes> <ext_len> <kex_modes_len> <psk_dhe_ke> <psk_ke>
<psk_ke> ::= b"\x00"
<psk_dhe_ke> ::= b"\x01"
# signature_algorithms_cert (4.2.3)
<ch_ext_signature_algorithms_cert> ::= <et_signature_algorithms_cert> <ext_len> <sigcert_list_len> <sigcert_list>
<sigcert_list> ::= <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> | <sig_rsa_pkcs1_sha256> <sig_rsa_pkcs1_sha384> <sig_rsa_pkcs1_sha512> <sig_ecdsa_secp256r1_sha256> | <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> <sig_rsa_pkcs1_sha256> <sig_rsa_pkcs1_sha1> <sig_ecdsa_sha1> | <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> <sig_private_use>
<sigcert_list_len> ::= <len16>
# certificate_authorities (4.2.4): DistinguishedName authorities<3..2^16-1>, DistinguishedName opaque<1..2^16-1> (DER Name)
# (the list sent is never the DN of the configured server CA: the setup's servers have one CA and no tested server reacts to the content; the breaking requests are <ch_ext_ca_empty_list> / <ch_ext_ca_empty_dn> in grammar3)
<ch_ext_certificate_authorities> ::= <et_certificate_authorities> <ext_len> <ca_list_len> <ca_dn_len> <ca_dn_der>
<ca_list_len> ::= <len16>
<ca_dn_len> ::= <len16>
<ca_dn_der> ::= <dn_name>
# RFC 5280 4.1.2.4 Name ::= RDNSequence ::= SEQUENCE OF RelativeDistinguishedName; RDN ::= SET OF AttributeTypeAndValue (one value each here); every length is below 128 (short form)
<dn_name> ::= b"\x30" <dn_name_len> <dn_rdn>+
<dn_name_len> ::= <len8>
<dn_rdn> ::= b"\x31" <dn_rdn_len> b"\x30" <dn_atv_len> <dn_attr_type> <dn_attr_value>
<dn_rdn_len> ::= <len8>
<dn_atv_len> ::= <len8>
<dn_attr_type> ::= b"\x06\x03\x55\x04\x03" | b"\x06\x03\x55\x04\x0a" | b"\x06\x03\x55\x04\x0b" | b"\x06\x03\x55\x04\x07" | b"\x06\x03\x55\x04\x08"      # commonName, organizationName, organizationalUnitName, localityName, stateOrProvinceName
<dn_attr_value> ::= b"\x0c" <dn_val_len> <dn_val>      # UTF8String
<dn_val_len> ::= <len8>
<dn_val> ::= rb'[A-Za-z0-9]{1,12}'
where forall <e> in <dn_name>: <e>.<dn_name_len> == uint8(tlen(<e>) - 2)
where forall <e> in <dn_rdn>: <e>.<dn_rdn_len> == uint8(tlen(<e>) - 2)
where forall <e> in <dn_rdn>: <e>.<dn_atv_len> == uint8(tlen(<e>) - 4)
where forall <e> in <dn_attr_value>: <e>.<dn_val_len> == uint8(tlen(<e>) - 2)
# legacy (TLS 1.2 and earlier) extensions of the extension RFCs; a TLS 1.3 server ignores them
<ch_ext_ec_point_formats> ::= <et_ec_point_formats> <ext_len> <ecpf_list_len> <ecpf_uncompressed>     # RFC 8422 5.1.2
<ecpf_list_len> ::= <len8>
<ecpf_uncompressed> ::= b"\x00"
<ch_ext_extended_master_secret> ::= <et_extended_master_secret> <ext_len>                                # RFC 7627 empty
<ch_ext_encrypt_then_mac> ::= <et_encrypt_then_mac> <ext_len>                                           # RFC 7366 empty
<ch_ext_session_ticket> ::= <et_session_ticket> <ext_len>                                               # RFC 5077 3.2 zero-length ticket request
<ch_ext_renegotiation_info> ::= <et_renegotiation_info> <ext_len> <reneg_len> 
<reneg_len> ::= b"\x00"                                                                                          # RFC 5746 3.2 initial handshake: zero length
<ch_ext_unknown> ::= <et_unknown> <ext_len>

where <ch_rec_len> == uint16(tlen(<ch_hs>))
where <ch_hs_len> == uint24(tlen(<ch_body>))
where <ch_suites_len> == uint16(tlen(<ch_suites_list>))
where <ch_suites_len_0rtt> == uint16(tlen(<suite_list_aes128_gcm>))
where <ch_ext_len> == uint16(tlen(<ch_extensions>) - 2)
where <sni_list_len> == uint16(tlen(<ch_ext_sni>) - 6)
where <sni_host_len> == uint16(tlen(<sni_host_name>))
where <alpn_list_len> == uint16(tlen(<ch_ext_alpn>) - 6)
where <alpn_name_len> == uint8(tlen(<alpn_name>))
where <sni_host_len_wrong> == uint16(tlen(<sni_host_name_wrong>))
where <alpn_name_len_wrong> == uint8(tlen(<alpn_name_wrong>))
where <sni_list_len_wrong> == uint16(tlen(<ch_ext_sni_wrong>) - 6)
where <alpn_list_len_wrong> == uint16(tlen(<ch_ext_alpn_wrong>) - 6)
where forall <e> in <ch_ext_sni_wrong>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_alpn_wrong>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_versions>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_versions>: <e>.<sv_list_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_signature_algorithms>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_signature_algorithms>: <e>.<sig_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_x25519>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_x25519>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_secp256r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_secp256r1>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_secp384r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_secp384r1>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_secp521r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_secp521r1>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_x448>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_x448>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_x25519_secp256r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_x25519_secp256r1>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_secp256r1_x25519>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_secp256r1_x25519>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_supported_groups_many>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_many>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_x25519>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_x25519>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_secp256r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_secp256r1>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_secp384r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_secp384r1>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_secp521r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_secp521r1>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_x448>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_x448>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_x25519_secp256r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_x25519_secp256r1>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_empty>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_empty>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_sni>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_alpn>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_max_fragment_length>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_status_request>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_post_handshake_auth>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_psk_kex_modes>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_psk_kex_modes>: <e>.<kex_modes_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_psk_kex_modes_ke>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_psk_kex_modes_ke>: <e>.<kex_modes_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_psk_kex_modes_dhe>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_psk_kex_modes_dhe>: <e>.<kex_modes_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_psk_kex_modes_both>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_psk_kex_modes_both>: <e>.<kex_modes_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_signature_algorithms_cert>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_signature_algorithms_cert>: <e>.<sigcert_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_certificate_authorities>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_certificate_authorities>: <e>.<ca_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_ec_point_formats>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_ec_point_formats>: <e>.<ecpf_list_len> == uint8(tlen(<e>) - 5)
where forall <e> in <ch_ext_extended_master_secret>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_encrypt_then_mac>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_session_ticket>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_renegotiation_info>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_unknown>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ca_dn_len> == uint16(tlen(<ca_dn_der>))

# RFC 7919 finite-field groups (RFC 9846 4.3.7, 4.3.8.1): key_exchange is Y left-padded to the length of p.
# RFC 7919 ffdhe8192: its key_share is sent alone, in the ClientHello request <bad_ffdhe8192_rec> (grammar3.in: valid values, every reply accepted, no max_fragment_length) and not in <ch_groups_and_shares>:
# together with max_fragment_length 1024 a server splits its 1078-byte ServerHello over two records (handshake fragmentation: the TODO in the omissions block); nearest nonterminal <ch_groups_and_shares>.
<named_group_ffdhe2048> ::= b"\x01\x00"
<ks_key_len_ffdhe2048> ::= b"\x01\x00"
<ks_key_ffdhe2048> ::= rb'[\x00-\xff]{256}' := gen_keyshare_pub(256)
<ks_entry_ffdhe2048> ::= <named_group_ffdhe2048> <ks_key_len_ffdhe2048> <ks_key_ffdhe2048>
<ch_ext_supported_groups_ffdhe2048> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_ffdhe2048>
<ch_ext_key_share_ffdhe2048> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe2048>
<grp_ffdhe2048> ::= <ch_ext_supported_groups_ffdhe2048> <ch_ext_key_share_ffdhe2048>
where forall <e> in <ch_ext_supported_groups_ffdhe2048>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_ffdhe2048>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_ffdhe2048>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe2048>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<named_group_ffdhe3072> ::= b"\x01\x01"
<ks_key_len_ffdhe3072> ::= b"\x01\x80"
<ks_key_ffdhe3072> ::= rb'[\x00-\xff]{384}' := gen_keyshare_pub(257)
<ks_entry_ffdhe3072> ::= <named_group_ffdhe3072> <ks_key_len_ffdhe3072> <ks_key_ffdhe3072>
<ch_ext_supported_groups_ffdhe3072> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_ffdhe3072>
<ch_ext_key_share_ffdhe3072> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe3072>
<grp_ffdhe3072> ::= <ch_ext_supported_groups_ffdhe3072> <ch_ext_key_share_ffdhe3072>
where forall <e> in <ch_ext_supported_groups_ffdhe3072>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_ffdhe3072>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_ffdhe3072>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe3072>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<named_group_ffdhe4096> ::= b"\x01\x02"
<ks_key_len_ffdhe4096> ::= b"\x02\x00"
<ks_key_ffdhe4096> ::= rb'[\x00-\xff]{512}' := gen_keyshare_pub(258)
<ks_entry_ffdhe4096> ::= <named_group_ffdhe4096> <ks_key_len_ffdhe4096> <ks_key_ffdhe4096>
<ch_ext_supported_groups_ffdhe4096> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_ffdhe4096>
<ch_ext_key_share_ffdhe4096> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe4096>
<grp_ffdhe4096> ::= <ch_ext_supported_groups_ffdhe4096> <ch_ext_key_share_ffdhe4096>
where forall <e> in <ch_ext_supported_groups_ffdhe4096>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_ffdhe4096>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_ffdhe4096>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe4096>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<named_group_ffdhe6144> ::= b"\x01\x03"
<ks_key_len_ffdhe6144> ::= b"\x03\x00"
<ks_key_ffdhe6144> ::= rb'[\x00-\xff]{768}' := gen_keyshare_pub(259)
<ks_entry_ffdhe6144> ::= <named_group_ffdhe6144> <ks_key_len_ffdhe6144> <ks_key_ffdhe6144>
<ch_ext_supported_groups_ffdhe6144> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_ffdhe6144>
<ch_ext_key_share_ffdhe6144> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe6144>
<grp_ffdhe6144> ::= <ch_ext_supported_groups_ffdhe6144> <ch_ext_key_share_ffdhe6144>
where forall <e> in <ch_ext_supported_groups_ffdhe6144>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_ffdhe6144>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_ffdhe6144>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe6144>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<named_group_ffdhe8192> ::= b"\x01\x04"
<ks_key_len_ffdhe8192> ::= b"\x04\x00"
<ks_key_ffdhe8192> ::= rb'[\x00-\xff]{1024}' := gen_keyshare_pub(260)
<ks_entry_ffdhe8192> ::= <named_group_ffdhe8192> <ks_key_len_ffdhe8192> <ks_key_ffdhe8192>
<ch_ext_supported_groups_ffdhe8192> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_ffdhe8192>
<ch_ext_key_share_ffdhe8192> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe8192>
<grp_ffdhe8192> ::= <ch_ext_supported_groups_ffdhe8192> <ch_ext_key_share_ffdhe8192>
where forall <e> in <ch_ext_supported_groups_ffdhe8192>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_ffdhe8192>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_ffdhe8192>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe8192>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<ch_ext_supported_groups_mixed> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519> <named_group_secp256r1> <named_group_ffdhe2048> <named_group_ffdhe3072> <named_group_ffdhe4096> <named_group_ffdhe6144> <named_group_ffdhe8192>
where forall <e> in <ch_ext_supported_groups_mixed>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_mixed>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
<grp_mixed_x25519_share> ::= <ch_ext_supported_groups_mixed> <ch_ext_key_share_x25519>      # RFC 7919 3: ECDHE and FFDHE groups in one supported_groups extension

# certificate_authorities with two DistinguishedNames (CN=foo and C=XX,O=bar)
<ch_ext_certificate_authorities_two> ::= <et_certificate_authorities> <ext_len> <ca2_list_len> <ca2_len1> <ca2_der1> <ca2_len2> <ca2_der2>
<ca2_list_len> ::= <len16>
<ca2_len1> ::= <len16>
<ca2_len2> ::= <len16>
<ca2_der1> ::= <dn_name>
<ca2_der2> ::= <dn_name>
where <ca2_list_len> == uint16(tlen(<ch_ext_certificate_authorities_two>) - 6)
where <ca2_len1> == uint16(tlen(<ca2_der1>))
where <ca2_len2> == uint16(tlen(<ca2_der2>))
where forall <e> in <ch_ext_certificate_authorities_two>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
# session_ticket (RFC 5077 3.2) carrying a ticket of an earlier session: a TLS 1.3 server ignores it (the server was restarted: it cannot know it)
<ch_ext_session_ticket_data> ::= <et_session_ticket> <ext_len> <st_ticket>
<st_ticket> ::= rb'[\x00-\xff]+'
where forall <e> in <ch_ext_session_ticket_data>: <e>.<ext_len> == uint16(tlen(<e>) - 4)

# application_layer_protocol_negotiation with two protocol names, in descending preference (RFC 7301 3.1): the server picks one
<ch_ext_alpn_two> ::= <et_alpn> <ext_len> <alpn2_list_len> <alpn2_len1> <alpn2_name1> <alpn2_len2> <alpn2_name2>
<alpn2_list_len> ::= <len16>
<alpn2_len1> ::= <len8>
<alpn2_len2> ::= <len8>
<alpn2_name1> ::= rb'[\x00-\xff]+' := random.choice(ALPN_PROTOCOLS).encode()
<alpn2_name2> ::= rb'[\x00-\xff]+' := random.choice(ALPN_PROTOCOLS).encode()
where <alpn2_list_len> == uint16(tlen(<ch_ext_alpn_two>) - 6)
where <alpn2_len1> == uint8(tlen(<alpn2_name1>))
where <alpn2_len2> == uint8(tlen(<alpn2_name2>))
where forall <e> in <ch_ext_alpn_two>: <e>.<ext_len> == uint16(tlen(<e>) - 4)

# ===================== received plaintext records: ServerHello, HelloRetryRequest, alerts, change_cipher_spec =====================
# the fragment is framed by the record length; the message inside it is parsed from exactly those bytes (converter pair, same data)
<sh_rec> ::= <ct_handshake> <rec_version_legacy> <sh_frag>
<sh_frag> ::= <sh_frag_len> rb'[\x00-\xff]{16}'{q16(<sh_frag_len>)} rb'[\x00-\xff]'{r16(<sh_frag_len>)} := frame16(<sh_payload>)
<sh_frag_len> ::= <len16>
<sh_payload> ::= <sh_msg> := unframe16(<sh_frag>)
# 4.1.3 struct { ProtocolVersion legacy_version = 0x0303; Random random; opaque legacy_session_id_echo<0..32>; CipherSuite cipher_suite;
#                uint8 legacy_compression_method = 0; Extension extensions<6..2^16-1>; } ServerHello
# a ServerHello that does not select a PSK: supported_versions + key_share (4.2.8); the one that selects a PSK is <shp_msg> (the state after it differs, A.1 WAIT_EE -> WAIT_FINISHED)
<sh_msg> ::= b"\x02" <sh_hs_len> <sh_legacy_version> <sh_random> <sh_session_id_echo> <sh_cipher_suite> <sh_compression> <sh_extensions>
<sh_extensions> ::= <sh_exts_len> <sh_ext>*
<sh_ext> ::= <ext_sv> | <ext_ks_sh> | <ext_x>
<shp_rec> ::= <ct_handshake> <rec_version_legacy> <shp_frag>
<shp_frag> ::= <shp_frag_len> rb'[\x00-\xff]{16}'{q16(<shp_frag_len>)} rb'[\x00-\xff]'{r16(<shp_frag_len>)} := frame16(<shp_payload>)
<shp_frag_len> ::= <len16>
<shp_payload> ::= <shp_msg> := unframe16(<shp_frag>)
# 4.3.11: ServerHello selecting a PSK: pre_shared_key { uint16 selected_identity } (anywhere in the extension block of the ServerHello), key_share only for psk_dhe_ke
<shp_msg> ::= b"\x02" <shp_hs_len> <sh_legacy_version> <sh_random> <sh_session_id_echo> <sh_cipher_suite> <sh_compression> <shp_extensions>
<shp_extensions> ::= <shp_exts_len> <sh_ext>* <ext_psk_sh> <sh_ext>*
<shp_hs_len> ::= <len24>
<shp_exts_len> ::= <len16>
# typed extension payloads of the messages that carry a cryptographic context: the extension type selects the structure (4.3.1, 4.3.8, 4.3.2, 4.3.11)
<ext_sv> ::= b"\x00\x2b\x00\x02\x03\x04"                       # 4.3.1 selected_version = 0x0304
<ext_ks_sh> ::= b"\x00\x33" <ext_len> <ks_sh_group> <ks_sh_kex_len> <ks_sh_kex>     # 4.3.8 KeyShareServerHello { KeyShareEntry server_share }
<ks_sh_group> ::= rb'[\x00-\xff]{2}'
<ks_sh_kex_len> ::= <len16>
<ks_sh_kex> ::= rb'[\x00-\xff]'{n16(<ks_sh_kex_len>)}
<ext_psk_sh> ::= b"\x00\x29\x00\x02" <psk_sh_selected>           # 4.3.11 selected_identity
<psk_sh_selected> ::= rb'[\x00-\xff]{2}'
<ext_ks_hrr> ::= b"\x00\x33\x00\x02" <ks_hrr_group>               # 4.3.8 KeyShareHelloRetryRequest { NamedGroup selected_group }
<ks_hrr_group> ::= rb'[\x00-\xff]{2}'
<ext_cookie_hrr> ::= b"\x00\x2c" <ext_len> <cookie_len> <cookie_data>      # 4.3.2 Cookie { opaque cookie<1..2^16-1> }
<cookie_len> ::= <len16>
<cookie_data> ::= rb'[\x00-\xff]{16}'{q16(<cookie_len>)} rb'[\x00-\xff]'{r16(<cookie_len>)}
# any other extension of a ServerHello / HelloRetryRequest: the generic fallback (types the manifest leaves out); the types above are excluded
<ext_x> ::= <ext_type_x> <ext_data>
<ext_type_x> ::= rb'(\x00[\x00-\x28\x2a\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'
<hrr_rec> ::= <ct_handshake> <rec_version_legacy> <hrr_frag>
<hrr_frag> ::= <hrr_frag_len> rb'[\x00-\xff]{16}'{q16(<hrr_frag_len>)} rb'[\x00-\xff]'{r16(<hrr_frag_len>)} := frame16(<hrr_payload>)
<hrr_frag_len> ::= <len16>
<hrr_payload> ::= <hrr_msg> := unframe16(<hrr_frag>)
<hrr_msg> ::= b"\x02" <hrr_hs_len> <sh_legacy_version> <hrr_random> <sh_session_id_echo> <sh_cipher_suite> <sh_compression> <hrr_extensions>
<hrr_extensions> ::= <hrr_exts_len> <hrr_ext>*
<hrr_ext> ::= <ext_sv> | <ext_ks_hrr> | <ext_cookie_hrr> | <ext_x>      # 4.3.2: the cookie, if any, is copied into the second ClientHello (<ch2_cookie_part>)
<hrr_exts_len> ::= <len16>   # 4.1.4 same structure, special Random
<hrr_hs_len> ::= <len24>
<hrr_random> ::= b"\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
<sh_hs_len> ::= <len24>
<sh_legacy_version> ::= b"\x03\x03"
<sh_random> ::= rb'(?!\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c)[\x00-\xff]{32}'      # 4.1.3: not the HelloRetryRequest random (the HelloRetryRequest is <hrr_msg>: one reading only)
<sh_session_id_echo> ::= <sh_sid_len> rb'[\x00-\xff]'{n8(<sh_sid_len>)}
<sh_sid_len> ::= <len8>
<sh_cipher_suite> ::= rb'[\x00-\xff]{2}'
<sh_compression> ::= b"\x00"
<sh_exts_len> ::= <len16>
<ext> ::= <ext_type> <ext_data>
<ext_type> ::= rb'[\x00-\xff]{2}'
<ext_len> ::= <len16>
# 4.3 Extension { ExtensionType extension_type; opaque extension_data<0..2^16-1>; }: ONE framing of the length and the data counted by it (16-octet chunks + remainder: fewer nodes to parse, measured on <ch2psk_rec>), shared by every
# generic extension rule of every message type (<ext>, <ext_x>, <ee_ext_x>, <cr_ext_x>, <nst_ext_x> and the second ClientHello's items <ch2_ext_item>); only the type part differs per message (the exclusions of the typed extensions)
<ext_data> ::= <ext_len> rb'[\x00-\xff]{16}'{q16(<ext_len>)} rb'[\x00-\xff]'{r16(<ext_len>)}
where <sh_random> != HRR_RANDOM
where <sh_random> != ch_random_now()
where sh_ok(<sh_extensions>)
where shp_ok(<shp_extensions>)
where suite_offered(<sh_cipher_suite>)
where echo_ok(<sh_session_id_echo>)
where hrr_ok(<hrr_extensions>)
where <hrr_exts_len> == uint16(tlen(<hrr_extensions>) - 2)
where <hrr_hs_len> == uint24(tlen(<hrr_msg>) - 4)
where n16(<sh_frag_len>) <= 16384
where n16(<shp_frag_len>) <= 16384
where n16(<hrr_frag_len>) <= 16384
where <sh_hs_len> == uint24(tlen(<sh_msg>) - 4)
where <shp_hs_len> == uint24(tlen(<shp_msg>) - 4)
where <sh_exts_len> == uint16(tlen(<sh_extensions>) - 2)
where <shp_exts_len> == uint16(tlen(<shp_extensions>) - 2)
where forall <e> in <ext_ks_sh>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ext_cookie_hrr>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <cookie_len> == uint16(tlen(<ext_cookie_hrr>) - 6)

# 5.1 a plaintext ServerHello / HelloRetryRequest split over records: <shs_C_frag_rec>+ <shs_C_last_rec>, one family of part nonterminals per reply class C (sh, hrr), as the unsplit replies are different nonterminals (<sh_rec>, <hrr_rec>) that lead to different states.
# Derived in the reply states of the plain ClientHello (<state_reply_ch>: <shs_split_ch>) and of the second ClientHello (<state_reply_ch2>: <shs_split_ch2>); the other reply states take the unsplit messages only (TODO below, with the measurements). The parts parse as opaque fragments
# (a record that is a part is labelled by the party class; open_shs_frag gives the fragment of a part, open_shs_C_last the fragment of the LAST part only when the completed message belongs to class C: the hello random is the HelloRetryRequest random), so only the family of the
# message's class parses, and the message is checked once on the whole from its last part (frag_whole_ok("sh"): sh_whole_ok = the checks of <sh_msg>, <shp_msg>, <hrr_msg>). One family for all classes made the state paths ambiguous (ambiguity_check.py: the same parts followed by two different states).
# TODO: RFC 9846 5.1 the plaintext ServerHello selecting a PSK (<shp_rec>) and the HelloRetryRequest split over records in the reply states of the PSK ClientHellos (<state_reply_psk_ch>, <state_reply_xpske>, <state_reply_xpsk>, <state_reply_ch2psk>, ...), and in <state_reply_ch_any> / <state_reply_ch_end> etc.:
#       built with a family per class (sh, shp, hrr) in all fifteen reply states: ambiguity_check.py found no ambiguity, but the automaton grew from 1075 to 1212 states (1155 with the five main reply states) and the median request delay (900 s verify run, Mbed TLS) was 502 ms (the turn-6 grammar: 504 ms in the review's run,
#       automaton of 1064 states); the planner keeps plans toward the paths of an alternative that no tested server takes (none splits a plaintext handshake record), so each alternative costs request time in every session. Reason (1): the forms beyond the two reply states above exceed the 500 ms limit.
<shs_sh_frag_rec> ::= <ct_handshake> <rec_version_legacy> <shs_sh_frag_ct>
<shs_sh_frag_ct> ::= <shs_sh_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<shs_sh_frag_ct_len>)} rb'[\x00-\xff]'{r16(<shs_sh_frag_ct_len>)} := frame16(<shs_sh_frag_inner>)
<shs_sh_frag_ct_len> ::= <len16>
<shs_sh_frag_inner> ::= <shs_sh_frag_msg> := open_shs_frag(<shs_sh_frag_ct>)
<shs_sh_frag_msg> ::= rb'[\x00-\xff]+'
<shs_sh_last_rec> ::= <ct_handshake> <rec_version_legacy> <shs_sh_last_ct>
<shs_sh_last_ct> ::= <shs_sh_last_ct_len> rb'[\x00-\xff]{16}'{q16(<shs_sh_last_ct_len>)} rb'[\x00-\xff]'{r16(<shs_sh_last_ct_len>)} := frame16(<shs_sh_last_inner>)
<shs_sh_last_ct_len> ::= <len16>
<shs_sh_last_inner> ::= <shs_sh_last_msg> := open_shs_sh_last(<shs_sh_last_ct>)
<shs_sh_last_msg> ::= rb'[\x00-\xff]+'
where n16(<shs_sh_frag_ct_len>) <= 16384
where n16(<shs_sh_last_ct_len>) <= 16384
where forall <m> in <shs_sh_last_msg>: frag_whole_ok("sh", <m>)
<shs_sh_parts> ::= <Server:shs_sh_frag_rec>+ <Server:shs_sh_last_rec>
<shs_hrr_frag_rec> ::= <ct_handshake> <rec_version_legacy> <shs_hrr_frag_ct>
<shs_hrr_frag_ct> ::= <shs_hrr_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<shs_hrr_frag_ct_len>)} rb'[\x00-\xff]'{r16(<shs_hrr_frag_ct_len>)} := frame16(<shs_hrr_frag_inner>)
<shs_hrr_frag_ct_len> ::= <len16>
<shs_hrr_frag_inner> ::= <shs_hrr_frag_msg> := open_shs_frag(<shs_hrr_frag_ct>)
<shs_hrr_frag_msg> ::= rb'[\x00-\xff]+'
<shs_hrr_last_rec> ::= <ct_handshake> <rec_version_legacy> <shs_hrr_last_ct>
<shs_hrr_last_ct> ::= <shs_hrr_last_ct_len> rb'[\x00-\xff]{16}'{q16(<shs_hrr_last_ct_len>)} rb'[\x00-\xff]'{r16(<shs_hrr_last_ct_len>)} := frame16(<shs_hrr_last_inner>)
<shs_hrr_last_ct_len> ::= <len16>
<shs_hrr_last_inner> ::= <shs_hrr_last_msg> := open_shs_hrr_last(<shs_hrr_last_ct>)
<shs_hrr_last_msg> ::= rb'[\x00-\xff]+'
where n16(<shs_hrr_frag_ct_len>) <= 16384
where n16(<shs_hrr_last_ct_len>) <= 16384
where forall <m> in <shs_hrr_last_msg>: frag_whole_ok("sh", <m>)
<shs_hrr_parts> ::= <Server:shs_hrr_frag_rec>+ <Server:shs_hrr_last_rec>
<shs_split_ch> ::= <shs_sh_parts> <Server:ccs_rec>? <state_wait_ee> | <shs_hrr_parts> <state_start_hrr>
<shs_split_ch2> ::= <shs_sh_parts> <Server:ccs_rec>? <state_wait_ee>

<ccs_ch2_rec> ::= <ccs_rec>         # the client's dummy change_cipher_spec before its second ClientHello (D.4)
<ccs_flight_rec> ::= <ccs_rec>      # ... and before its encrypted flight after a CertificateRequest
<ccs_rec> ::= <ct_change_cipher_spec> <rec_version_legacy> b"\x00\x01\x01"      # 5.1 / D.4 dummy change_cipher_spec: one byte 0x01
# 6 Alert { AlertLevel level; AlertDescription description; }; an alert record holds exactly one alert (C137)
<alert_plain_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert>
<alert> ::= <alert_level_warning> <alert_close_notify> | <alert_level_fatal> <alert_description_fatal>      # 6: close_notify is a closure alert (warning), the error alerts of 6.2 and unknown types are fatal; a user_canceled warning is <alert_plain_uc_rec>, which 6.1 requires to be followed by a close_notify (<plain_alerts>)
<alert_plain_cn_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_warning> <alert_close_notify>      # 6.1 the close_notify that must follow a user_canceled
<alert_plain_uc_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_warning> <alert_user_canceled>      # 6.1 "This alert MUST be followed by a close_notify"
# 6.1: every server alert position of a plaintext reply: a fatal alert or a close_notify (then the close, 6.2: the alert is only a SHOULD), or user_canceled followed by close_notify. A user_canceled warning followed directly by the close, or by nothing, is not derived (C157).
<plain_alerts> ::= <Server:alert_plain_rec> <Server:alert_plain_rec>? <Server:conn_closed>? | <Server:alert_plain_uc_rec> <Server:alert_plain_cn_rec> <Server:conn_closed>?
<alert_level_warning> ::= b"\x01"
<alert_level_fatal> ::= b"\x02"
<alert_description_fatal> ::= <alert_unexpected_message> | <alert_bad_record_mac> | <alert_record_overflow> | <alert_handshake_failure> | <alert_bad_certificate> | <alert_unsupported_certificate> | <alert_certificate_revoked> | <alert_certificate_expired> | <alert_certificate_unknown> | <alert_illegal_parameter> | <alert_unknown_ca> | <alert_access_denied> | <alert_decode_error> | <alert_decrypt_error> | <alert_protocol_version> | <alert_insufficient_security> | <alert_internal_error> | <alert_inappropriate_fallback> | <alert_user_canceled> | <alert_missing_extension> | <alert_unsupported_extension> | <alert_unrecognized_name> | <alert_bad_certificate_status_response> | <alert_unknown_psk_identity> | <alert_certificate_required> | <alert_general_error> | <alert_no_application_protocol> | <alert_other>
<alert_close_notify> ::= b"\x00"
<alert_unexpected_message> ::= b"\x0a"
<alert_bad_record_mac> ::= b"\x14"
<alert_record_overflow> ::= b"\x16"
<alert_handshake_failure> ::= b"\x28"
<alert_bad_certificate> ::= b"\x2a"
<alert_unsupported_certificate> ::= b"\x2b"
<alert_certificate_revoked> ::= b"\x2c"
<alert_certificate_expired> ::= b"\x2d"
<alert_certificate_unknown> ::= b"\x2e"
<alert_illegal_parameter> ::= b"\x2f"
<alert_unknown_ca> ::= b"\x30"
<alert_access_denied> ::= b"\x31"
<alert_decode_error> ::= b"\x32"
<alert_decrypt_error> ::= b"\x33"
<alert_protocol_version> ::= b"\x46"
<alert_insufficient_security> ::= b"\x47"
<alert_internal_error> ::= b"\x50"
<alert_inappropriate_fallback> ::= b"\x56"
<alert_user_canceled> ::= b"\x5a"
<alert_missing_extension> ::= b"\x6d"
<alert_unsupported_extension> ::= b"\x6e"
<alert_unrecognized_name> ::= b"\x70"
<alert_bad_certificate_status_response> ::= b"\x71"
<alert_unknown_psk_identity> ::= b"\x73"
<alert_certificate_required> ::= b"\x74"
<alert_no_application_protocol> ::= b"\x78"
<alert_general_error> ::= b"\x75"
<alert_other> ::= rb'[\x01-\x09\x0b-\x13\x15\x17-\x27\x29\x34-\x45\x48-\x4f\x51-\x55\x57-\x59\x5b-\x6c\x6f\x72\x76-\x77\x79-\xff]'      # generic fallback for the alert codes the manifest's texts leave out; excludes every code above (never sent)
<conn_closed> ::= b"\xffTLS-CLOSED"      # event message of the party class: the server closed the TCP connection

# ===================== received protected handshake messages (4.3.1 - 4.7.2) =====================
<ee_rec> ::= <ct_application_data> <rec_version_legacy> <ee_ct>
<ee_ct> ::= <ee_ct_len> rb'[\x00-\xff]{16}'{q16(<ee_ct_len>)} rb'[\x00-\xff]'{r16(<ee_ct_len>)} := seal_hs_s(<ee_inner>)
<ee_ct_len> ::= <len16>
<ee_inner> ::= <ee_msg> := open_hs_s(<ee_ct>)
where n16(<ee_ct_len>) <= 16640
<ee_msg> ::= b"\x08" <ee_hs_len> <ee_exts_len> <ee_ext>*              # 4.3.1 EncryptedExtensions { Extension extensions<0..2^16-1> } (no early_data: the server did not accept early data)
<ee_hs_len> ::= <len24>
<ee_exts_len> ::= <len16>
# EncryptedExtensions of a server that accepted early data (4.3.10: early_data is empty in EncryptedExtensions): the state after it differs (EndOfEarlyData)
<eee_rec> ::= <ct_application_data> <rec_version_legacy> <eee_ct>
<eee_ct> ::= <eee_ct_len> rb'[\x00-\xff]{16}'{q16(<eee_ct_len>)} rb'[\x00-\xff]'{r16(<eee_ct_len>)} := seal_hs_s(<eee_inner>)
<eee_ct_len> ::= <len16>
<eee_inner> ::= <eee_msg> := open_hs_s(<eee_ct>)
where n16(<eee_ct_len>) <= 16640
<eee_msg> ::= b"\x08" <eee_hs_len> <eee_exts_len> <ee_ext>* <ext_early_ee> <ee_ext>*
<eee_hs_len> ::= <len24>
<eee_exts_len> ::= <len16>
<ext_early_ee> ::= b"\x00\x2a\x00\x00"
# the extension type selects the payload (4.2): server_name (RFC 6066 3: empty), max_fragment_length (RFC 6066 4), supported_groups (4.2.7), ALPN (RFC 7301 3.1: one ProtocolName); any other type: the generic fallback
<ee_ext> ::= <ee_ext_sni> | <ee_ext_mfl> | <ee_ext_groups> | <ee_ext_alpn> | <ee_ext_x>
<ee_ext_sni> ::= b"\x00\x00\x00\x00"
<ee_ext_mfl> ::= b"\x00\x01\x00\x01" <ee_mfl_value>
<ee_mfl_value> ::= b"\x01" | b"\x02" | b"\x03" | b"\x04" | <ee_mfl_invalid>
<ee_mfl_invalid> ::= rb'[\x00\x05-\xff]'      # RFC 6066 4: not one of the four values; the server echoing it implements the extension and had to abort with illegal_parameter (_ee_semantics_ok rejects it, with the value shown)
<ee_ext_groups> ::= b"\x00\x0a" <ext_len> <ee_groups_len> <ee_group>+
<ee_groups_len> ::= <len16>
<ee_group> ::= rb'[\x00-\xff]{2}'
<ee_ext_alpn> ::= b"\x00\x10" <ext_len> <ee_alpn_list_len> <ee_alpn_name_len> <ee_alpn_name>
<ee_alpn_list_len> ::= <len16>
<ee_alpn_name_len> ::= <len8>
<ee_alpn_name> ::= rb'[\x00-\xff]'{n8(<ee_alpn_name_len>)}
<ee_ext_x> ::= <ext_type_ee> <ext_data>
<ext_type_ee> ::= rb'(\x00[\x02-\x09\x0b-\x0f\x11-\x29\x2b-\xff]|[\x01-\xff][\x00-\xff])'
where forall <e> in <ee_ext_groups>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ee_groups_len> == uint16(tlen(<ee_ext_groups>) - 6)
where forall <e> in <ee_ext_alpn>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ee_alpn_list_len> == uint16(tlen(<ee_ext_alpn>) - 6)
where n8(<ee_alpn_name_len>) >= 1
where <ee_hs_len> == uint24(tlen(<ee_msg>) - 4)
where <eee_hs_len> == uint24(tlen(<eee_msg>) - 4)
where ee_extensions_ok(<ee_msg>)
where ee_extensions_ok(<eee_msg>)
where <ee_exts_len> == uint16(tlen(<ee_msg>) - 6)
where <eee_exts_len> == uint16(tlen(<eee_msg>) - 6)

<cr_rec> ::= <ct_application_data> <rec_version_legacy> <cr_ct>
<cr_ct> ::= <cr_ct_len> rb'[\x00-\xff]{16}'{q16(<cr_ct_len>)} rb'[\x00-\xff]'{r16(<cr_ct_len>)} := seal_hs_s(<cr_inner>)
<cr_ct_len> ::= <len16>
<cr_inner> ::= <cr_msg> := open_hs_s(<cr_ct>)
where n16(<cr_ct_len>) <= 16640
# 4.3.2 CertificateRequest { opaque certificate_request_context<0..2^8-1>; Extension extensions<2..2^16-1> }
<cr_msg> ::= b"\x0d" <cr_hs_len> <cr_ctx_len> rb'[\x00-\xff]'{n8(<cr_ctx_len>)} <cr_exts_len> <cr_ext>+
# the extension type selects the payload (4.3.2, 4.2): signature_algorithms (4.2.3), signature_algorithms_cert, status_request (empty, 4.4.2.1), certificate_authorities (4.2.4), oid_filters (4.2.5)
<cr_ext> ::= <cr_ext_sigalgs> | <cr_ext_sigalgs_cert> | <cr_ext_status> | <cr_ext_cas> | <cr_ext_oid> | <cr_ext_x>
<cr_ext_sigalgs> ::= b"\x00\x0d" <ext_len> <crs_list_len> <crs_scheme>+
<crs_list_len> ::= <len16>
<crs_scheme> ::= <sig_scheme_std> | <sig_scheme_sha224>
<cr_ext_sigalgs_cert> ::= b"\x00\x32" <ext_len> <crc_list_len> <crc_scheme>+
<crc_list_len> ::= <len16>
<crc_scheme> ::= <sig_scheme_std> | <sig_scheme_sha224>
# any SignatureScheme code (received: every value is accepted by syntax; _sigalgs_ok rejects the ones 4.3.3 forbids) except the SHA-224 pairs, which are the tolerance below
<sig_scheme_std> ::= rb'[\x00-\x02\x04-\xff][\x00-\xff]'
# TOLERANCE sha224_in_certificate_request (wolfSSL default build): 4.3.3 "SHA-224 MUST NOT be used" in signature_algorithms / signature_algorithms_cert; guarded, accepted only if TOLERATED names it
<sig_scheme_sha224> ::= rb'\x03[\x00-\xff]'
where forall <x> in <sig_scheme_sha224>: tolerated("sha224_in_certificate_request")
<cr_ext_status> ::= b"\x00\x05\x00\x00"
<cr_ext_cas> ::= b"\x00\x2f" <ext_len> <cra_list_len> <cra_dn>+
<cra_list_len> ::= <len16>
<cra_dn> ::= <cra_dn_len> rb'[\x00-\xff]'{n16(<cra_dn_len>)}
<cra_dn_len> ::= <len16>
<cr_ext_oid> ::= b"\x00\x30" <ext_len> <cro_list_len> <cro_filter>*
<cro_list_len> ::= <len16>
<cro_filter> ::= <cro_oid_len> rb'[\x00-\xff]'{n8(<cro_oid_len>)} <cro_vals_len> rb'[\x00-\xff]'{n16(<cro_vals_len>)}
<cro_oid_len> ::= <len8>
<cro_vals_len> ::= <len16>
<cr_ext_x> ::= <crx_type> <ext_data>
<crx_type> ::= rb'(\x00[\x00-\x04\x06-\x0c\x0e-\x2e\x31\x33-\xff]|[\x01-\xff][\x00-\xff])'
where forall <e> in <cr_ext_sigalgs>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <crs_list_len> == uint16(tlen(<cr_ext_sigalgs>) - 6)
where forall <e> in <cr_ext_sigalgs_cert>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <crc_list_len> == uint16(tlen(<cr_ext_sigalgs_cert>) - 6)
where forall <e> in <cr_ext_cas>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <cra_list_len> == uint16(tlen(<cr_ext_cas>) - 6)
where forall <e> in <cr_ext_oid>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <cro_list_len> == uint16(tlen(<cr_ext_oid>) - 6)
where n16(<cra_dn_len>) >= 1
where n8(<cro_oid_len>) >= 1
<cr_hs_len> ::= <len24>
<cr_ctx_len> ::= <len8>
<cr_exts_len> ::= <len16>
where <cr_hs_len> == uint24(tlen(<cr_msg>) - 4)
where cr_ok(<cr_msg>)
where <cr_exts_len> == uint16(tlen(<cr_msg>) - 5 - n8(<cr_ctx_len>) - 2)

<cert_rec> ::= <ct_application_data> <rec_version_legacy> <cert_ct>
<cert_ct> ::= <cert_ct_len> rb'[\x00-\xff]{16}'{q16(<cert_ct_len>)} rb'[\x00-\xff]'{r16(<cert_ct_len>)} := seal_hs_s(<cert_inner>)
<cert_ct_len> ::= <len16>
<cert_inner> ::= <cert_msg> := open_hs_s(<cert_ct>)
where n16(<cert_ct_len>) <= 16640
# 4.4.2 Certificate { opaque certificate_request_context<0..2^8-1>; CertificateEntry certificate_list<0..2^24-1> }
<cert_msg> ::= b"\x0b" <cert_hs_len> <cert_ctx_len> rb'[\x00-\xff]'{n8(<cert_ctx_len>)} <cert_list_len> <cert_list>
<cert_hs_len> ::= <len24>
<cert_ctx_len> ::= <len8>
<cert_list_len> ::= <len24>
# CertificateEntry { select (certificate_type) { case X509: opaque cert_data<1..2^24-1>; case RawPublicKey: opaque ASN1_subjectPublicKeyInfo<1..2^24-1>; }; Extension extensions<0..2^16-1> }
# the certificate_list derives CertificateEntry+ (4.4.2): a length-counted cert_data (an X.509 certificate, RFC 5280: opaque here, parsed and checked by cert_list_valid) in 16-octet chunks like the record bodies,
# then the extensions block: only status_request (CertificateStatus, 4.4.2.1) and SignedCertificateTimestamp (RFC 6962) are allowed in a CertificateEntry (Table 1), each at most once (no type twice)
<cert_list> ::= <cert_entry>+
<cert_entry> ::= <ce_data_len> <ce_data> <ce_exts_len> <ce_ext_block>
<ce_data_len> ::= <len24>
<ce_data> ::= rb'[\x00-\xff]{16}'{q24(<ce_data_len>)} rb'[\x00-\xff]'{r24(<ce_data_len>)}
<ce_exts_len> ::= <len16>
<ce_ext_block> ::= <ce_ext_status>? <ce_ext_sct>? | <ce_ext_sct> <ce_ext_status>
<ce_ext_status> ::= b"\x00\x05" <ext_len> b"\x01" <ces_ocsp_len> rb'[\x00-\xff]'{n24(<ces_ocsp_len>)}       # CertificateStatus { status_type ocsp(1); OCSPResponse response<1..2^24-1> }
<ces_ocsp_len> ::= <len24>
<ce_ext_sct> ::= b"\x00\x12" <ext_len> <cesc_list_len> <cesc_sct>+       # SignedCertificateTimestampList { SerializedSCT sct_list<1..2^16-1> }
<cesc_list_len> ::= <len16>
<cesc_sct> ::= <cesc_sct_len> rb'[\x00-\xff]'{n16(<cesc_sct_len>)}
<cesc_sct_len> ::= <len16>
where forall <e> in <cert_entry>: <e>.<ce_exts_len> == uint16(tlen(<e>) - 3 - n24(<e>.<ce_data_len>) - 2)
where forall <e> in <ce_ext_status>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ce_ext_sct>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <cesc_list_len> == uint16(tlen(<ce_ext_sct>) - 6)
where n24(<ce_data_len>) >= 1
where n24(<ces_ocsp_len>) >= 1
where n16(<cesc_sct_len>) >= 1
where cert_list_valid(<cert_list>)
where cert_ctx_zero(<cert_ctx_len>)
where <cert_hs_len> == uint24(tlen(<cert_msg>) - 4)
where <cert_list_len> == uint24(tlen(<cert_msg>) - 8 - n8(<cert_ctx_len>))

<cv_rec> ::= <ct_application_data> <rec_version_legacy> <cv_ct>
<cv_ct> ::= <cv_ct_len> rb'[\x00-\xff]{16}'{q16(<cv_ct_len>)} rb'[\x00-\xff]'{r16(<cv_ct_len>)} := seal_hs_s(<cv_inner>)
<cv_ct_len> ::= <len16>
<cv_inner> ::= <cv_msg> := open_hs_s(<cv_ct>)
where n16(<cv_ct_len>) <= 16640
# 4.4.3 CertificateVerify { SignatureScheme algorithm; opaque signature<0..2^16-1> }
<cv_msg> ::= b"\x0f" <cv_hs_len> <sig_scheme_any> <cv_sig_len> rb'[\x00-\xff]'{n16(<cv_sig_len>)}
<cv_hs_len> ::= <len24>
<sig_scheme_any> ::= rb'[\x00-\xff]{2}'
<cv_sig_len> ::= <len16>
where <cv_hs_len> == uint24(tlen(<cv_msg>) - 4)
where cv_ok(<cv_msg>)

<sfin_rec> ::= <ct_application_data> <rec_version_legacy> <sfin_ct>
<sfin_ct> ::= <sfin_ct_len> rb'[\x00-\xff]{16}'{q16(<sfin_ct_len>)} rb'[\x00-\xff]'{r16(<sfin_ct_len>)} := seal_hs_s(<sfin_inner>)
<sfin_ct_len> ::= <len16>
<sfin_inner> ::= <sfin_msg> := open_hs_s(<sfin_ct>)
where n16(<sfin_ct_len>) <= 16640
<sfin_msg> ::= b"\x14" <sfin_hs_len> <verify_data>              # 4.4.4 Finished { opaque verify_data[Hash.length] }
<sfin_hs_len> ::= <len24>
<verify_data> ::= rb'[\x00-\xff]{32}' | rb'[\x00-\xff]{48}'                       # Hash.length of the suites of B.4: SHA-256, SHA-384
where <sfin_hs_len> == uint24(tlen(<verify_data>))
where fin_ok(<sfin_msg>)

# RFC 9846 5.1: a handshake message may be split over several records (a small maximum_fragment_length makes servers do so). One rule for the parts of a split message per type (<X_frag_rec>: a record that
# holds a part of it, <X_last_rec>: the record that completes it); the parts parse as opaque fragments and the message is checked once on the whole from its last part (frag_whole_ok: the same checks as
# the unsplit message, the party class reassembles the records in order). A message that is whole in one record stays <X_rec>.
<ee_frag_rec> ::= <ct_application_data> <rec_version_legacy> <ee_frag_ct>
<ee_frag_ct> ::= <ee_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<ee_frag_ct_len>)} rb'[\x00-\xff]'{r16(<ee_frag_ct_len>)} := seal_hs_s(<ee_frag_inner>)
<ee_frag_ct_len> ::= <len16>
<ee_frag_inner> ::= <ee_frag_msg> := open_hf_ee_frag_s(<ee_frag_ct>)
<ee_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<ee_frag_ct_len>) <= 16640
<ee_last_rec> ::= <ct_application_data> <rec_version_legacy> <ee_last_ct>
<ee_last_ct> ::= <ee_last_ct_len> rb'[\x00-\xff]{16}'{q16(<ee_last_ct_len>)} rb'[\x00-\xff]'{r16(<ee_last_ct_len>)} := seal_hs_s(<ee_last_inner>)
<ee_last_ct_len> ::= <len16>
<ee_last_inner> ::= <ee_last_msg> := open_hf_ee_last_s(<ee_last_ct>)
<ee_last_msg> ::= rb'[\x00-\xff]+'
where n16(<ee_last_ct_len>) <= 16640
where forall <m> in <ee_last_msg>: frag_whole_ok("ee", <m>)
<eee_frag_rec> ::= <ct_application_data> <rec_version_legacy> <eee_frag_ct>
<eee_frag_ct> ::= <eee_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<eee_frag_ct_len>)} rb'[\x00-\xff]'{r16(<eee_frag_ct_len>)} := seal_hs_s(<eee_frag_inner>)
<eee_frag_ct_len> ::= <len16>
<eee_frag_inner> ::= <eee_frag_msg> := open_hf_eee_frag_s(<eee_frag_ct>)
<eee_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<eee_frag_ct_len>) <= 16640
<eee_last_rec> ::= <ct_application_data> <rec_version_legacy> <eee_last_ct>
<eee_last_ct> ::= <eee_last_ct_len> rb'[\x00-\xff]{16}'{q16(<eee_last_ct_len>)} rb'[\x00-\xff]'{r16(<eee_last_ct_len>)} := seal_hs_s(<eee_last_inner>)
<eee_last_ct_len> ::= <len16>
<eee_last_inner> ::= <eee_last_msg> := open_hf_eee_last_s(<eee_last_ct>)
<eee_last_msg> ::= rb'[\x00-\xff]+'
where n16(<eee_last_ct_len>) <= 16640
where forall <m> in <eee_last_msg>: frag_whole_ok("eee", <m>)
<cr_frag_rec> ::= <ct_application_data> <rec_version_legacy> <cr_frag_ct>
<cr_frag_ct> ::= <cr_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<cr_frag_ct_len>)} rb'[\x00-\xff]'{r16(<cr_frag_ct_len>)} := seal_hs_s(<cr_frag_inner>)
<cr_frag_ct_len> ::= <len16>
<cr_frag_inner> ::= <cr_frag_msg> := open_hf_cr_frag_s(<cr_frag_ct>)
<cr_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<cr_frag_ct_len>) <= 16640
<cr_last_rec> ::= <ct_application_data> <rec_version_legacy> <cr_last_ct>
<cr_last_ct> ::= <cr_last_ct_len> rb'[\x00-\xff]{16}'{q16(<cr_last_ct_len>)} rb'[\x00-\xff]'{r16(<cr_last_ct_len>)} := seal_hs_s(<cr_last_inner>)
<cr_last_ct_len> ::= <len16>
<cr_last_inner> ::= <cr_last_msg> := open_hf_cr_last_s(<cr_last_ct>)
<cr_last_msg> ::= rb'[\x00-\xff]+'
where n16(<cr_last_ct_len>) <= 16640
where forall <m> in <cr_last_msg>: frag_whole_ok("cr", <m>)
<cert_frag_rec> ::= <ct_application_data> <rec_version_legacy> <cert_frag_ct>
<cert_frag_ct> ::= <cert_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<cert_frag_ct_len>)} rb'[\x00-\xff]'{r16(<cert_frag_ct_len>)} := seal_hs_s(<cert_frag_inner>)
<cert_frag_ct_len> ::= <len16>
<cert_frag_inner> ::= <cert_frag_msg> := open_hf_cert_frag_s(<cert_frag_ct>)
<cert_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<cert_frag_ct_len>) <= 16640
<cert_last_rec> ::= <ct_application_data> <rec_version_legacy> <cert_last_ct>
<cert_last_ct> ::= <cert_last_ct_len> rb'[\x00-\xff]{16}'{q16(<cert_last_ct_len>)} rb'[\x00-\xff]'{r16(<cert_last_ct_len>)} := seal_hs_s(<cert_last_inner>)
<cert_last_ct_len> ::= <len16>
<cert_last_inner> ::= <cert_last_msg> := open_hf_cert_last_s(<cert_last_ct>)
<cert_last_msg> ::= rb'[\x00-\xff]+'
where n16(<cert_last_ct_len>) <= 16640
where forall <m> in <cert_last_msg>: frag_whole_ok("cert", <m>)
<cv_frag_rec> ::= <ct_application_data> <rec_version_legacy> <cv_frag_ct>
<cv_frag_ct> ::= <cv_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<cv_frag_ct_len>)} rb'[\x00-\xff]'{r16(<cv_frag_ct_len>)} := seal_hs_s(<cv_frag_inner>)
<cv_frag_ct_len> ::= <len16>
<cv_frag_inner> ::= <cv_frag_msg> := open_hf_cv_frag_s(<cv_frag_ct>)
<cv_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<cv_frag_ct_len>) <= 16640
<cv_last_rec> ::= <ct_application_data> <rec_version_legacy> <cv_last_ct>
<cv_last_ct> ::= <cv_last_ct_len> rb'[\x00-\xff]{16}'{q16(<cv_last_ct_len>)} rb'[\x00-\xff]'{r16(<cv_last_ct_len>)} := seal_hs_s(<cv_last_inner>)
<cv_last_ct_len> ::= <len16>
<cv_last_inner> ::= <cv_last_msg> := open_hf_cv_last_s(<cv_last_ct>)
<cv_last_msg> ::= rb'[\x00-\xff]+'
where n16(<cv_last_ct_len>) <= 16640
where forall <m> in <cv_last_msg>: frag_whole_ok("cv", <m>)
<sfin_frag_rec> ::= <ct_application_data> <rec_version_legacy> <sfin_frag_ct>
<sfin_frag_ct> ::= <sfin_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<sfin_frag_ct_len>)} rb'[\x00-\xff]'{r16(<sfin_frag_ct_len>)} := seal_hs_s(<sfin_frag_inner>)
<sfin_frag_ct_len> ::= <len16>
<sfin_frag_inner> ::= <sfin_frag_msg> := open_hf_sfin_frag_s(<sfin_frag_ct>)
<sfin_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<sfin_frag_ct_len>) <= 16640
<sfin_last_rec> ::= <ct_application_data> <rec_version_legacy> <sfin_last_ct>
<sfin_last_ct> ::= <sfin_last_ct_len> rb'[\x00-\xff]{16}'{q16(<sfin_last_ct_len>)} rb'[\x00-\xff]'{r16(<sfin_last_ct_len>)} := seal_hs_s(<sfin_last_inner>)
<sfin_last_ct_len> ::= <len16>
<sfin_last_inner> ::= <sfin_last_msg> := open_hf_sfin_last_s(<sfin_last_ct>)
<sfin_last_msg> ::= rb'[\x00-\xff]+'
where n16(<sfin_last_ct_len>) <= 16640
where forall <m> in <sfin_last_msg>: frag_whole_ok("sfin", <m>)
<nst_frag_rec> ::= <ct_application_data> <rec_version_legacy> <nst_frag_ct>
<nst_frag_ct> ::= <nst_frag_ct_len> rb'[\x00-\xff]{16}'{q16(<nst_frag_ct_len>)} rb'[\x00-\xff]'{r16(<nst_frag_ct_len>)} := seal_hs_s(<nst_frag_inner>)
<nst_frag_ct_len> ::= <len16>
<nst_frag_inner> ::= <nst_frag_msg> := open_hf_nst_frag_s(<nst_frag_ct>)
<nst_frag_msg> ::= rb'[\x00-\xff]+'
where n16(<nst_frag_ct_len>) <= 16640
<nst_last_rec> ::= <ct_application_data> <rec_version_legacy> <nst_last_ct>
<nst_last_ct> ::= <nst_last_ct_len> rb'[\x00-\xff]{16}'{q16(<nst_last_ct_len>)} rb'[\x00-\xff]'{r16(<nst_last_ct_len>)} := seal_hs_s(<nst_last_inner>)
<nst_last_ct_len> ::= <len16>
<nst_last_inner> ::= <nst_last_msg> := open_hf_nst_last_s(<nst_last_ct>)
<nst_last_msg> ::= rb'[\x00-\xff]+'
where n16(<nst_last_ct_len>) <= 16640
where forall <m> in <nst_last_msg>: frag_whole_ok("nst", <m>)

# RFC 9846 5.1: "handshake messages MAY be coalesced into a single TLSPlaintext/TLSCiphertext record": the server's flight in ONE record: <co_a_rec> EncryptedExtensions Certificate CertificateVerify Finished (leads to
# <state_client_flight>) and <co_c_rec> EncryptedExtensions Finished after an accepted PSK; the messages are the shared <ee_msg>, <cert_msg>, <cv_msg>, <sfin_msg> with their own checks (fin_ok / cv_ok are keyed by the message, SESS reassembles
# every message of the record in order). Tested against a fixture server (dev/minisrv.py MINI_MODE=coalesce). The other sequences are a TODO below (measured request delays).
<co_a_msg> ::= <ee_msg> <cert_msg> <cv_msg> <sfin_msg>
<co_b_msg> ::= <ee_msg> <cr_msg> <cert_msg> <cv_msg> <sfin_msg>
<co_c_msg> ::= <ee_msg> <sfin_msg>
<co_a_rec> ::= <ct_application_data> <rec_version_legacy> <co_a_ct>
<co_a_ct> ::= <co_a_ct_len> rb'[\x00-\xff]{16}'{q16(<co_a_ct_len>)} rb'[\x00-\xff]'{r16(<co_a_ct_len>)} := seal_hs_s(<co_a_inner>)
<co_a_ct_len> ::= <len16>
<co_a_inner> ::= <co_a_msg> := open_hs_s(<co_a_ct>)
where n16(<co_a_ct_len>) <= 16640
<co_b_rec> ::= <ct_application_data> <rec_version_legacy> <co_b_ct>
<co_b_ct> ::= <co_b_ct_len> rb'[\x00-\xff]{16}'{q16(<co_b_ct_len>)} rb'[\x00-\xff]'{r16(<co_b_ct_len>)} := seal_hs_s(<co_b_inner>)
<co_b_ct_len> ::= <len16>
<co_b_inner> ::= <co_b_msg> := open_hs_s(<co_b_ct>)
where n16(<co_b_ct_len>) <= 16640
<co_c_rec> ::= <ct_application_data> <rec_version_legacy> <co_c_ct>
<co_c_ct> ::= <co_c_ct_len> rb'[\x00-\xff]{16}'{q16(<co_c_ct_len>)} rb'[\x00-\xff]'{r16(<co_c_ct_len>)} := seal_hs_s(<co_c_inner>)
<co_c_ct_len> ::= <len16>
<co_c_inner> ::= <co_c_msg> := open_hs_s(<co_c_ct>)
where n16(<co_c_ct_len>) <= 16640
<nst_rec> ::= <ct_application_data> <rec_version_legacy> <nst_ct>
<nst_ct> ::= <nst_ct_len> rb'[\x00-\xff]{16}'{q16(<nst_ct_len>)} rb'[\x00-\xff]'{r16(<nst_ct_len>)} := seal_hs_s(<nst_inner>)
<nst_ct_len> ::= <len16>
<nst_inner> ::= <nst_msg> := open_hs_s(<nst_ct>)
where n16(<nst_ct_len>) <= 16640
# 4.6.1 NewSessionTicket { uint32 ticket_lifetime; uint32 ticket_age_add; opaque ticket_nonce<0..255>; opaque ticket<1..2^16-1>; Extension extensions<0..2^16-2> }
<nst_msg> ::= b"\x04" <nst_hs_len> <nst_lifetime> <nst_age_add> <nst_nonce_len> rb'[\x00-\xff]'{n8(<nst_nonce_len>)} <nst_ticket_len> rb'[\x00-\xff]'{n16(<nst_ticket_len>)} <nst_exts_len> <nst_ext>*
# NewSessionTicket extensions (4.6.1): early_data carries max_early_data_size (4.2.10); any other type: the generic fallback
<nst_ext> ::= <nst_ext_early> | <nst_ext_x>
<nst_ext_early> ::= b"\x00\x2a\x00\x04" <nst_max_early_data>
<nst_max_early_data> ::= rb'[\x00-\xff]{4}'
<nst_ext_x> ::= <nstx_type> <ext_data>
<nstx_type> ::= rb'(\x00[\x00-\x29\x2b-\xff]|[\x01-\xff][\x00-\xff])'
<nst_hs_len> ::= <len24>
<nst_lifetime> ::= rb'[\x00-\xff]{4}'
<nst_age_add> ::= rb'[\x00-\xff]{4}'
<nst_nonce_len> ::= <len8>
<nst_ticket_len> ::= <len16>
<nst_exts_len> ::= <len16>
where <nst_hs_len> == uint24(tlen(<nst_msg>) - 4)
where n16(<nst_ticket_len>) >= 1
where nst_lifetime_ok(<nst_lifetime>)
where nst_ext_ok(<nst_msg>)
where nst_fresh_age_add(<nst_msg>)
where <nst_exts_len> == uint16(tlen(<nst_msg>) - 4 - 8 - 1 - n8(<nst_nonce_len>) - 2 - n16(<nst_ticket_len>) - 2)

# 4.6.3 KeyUpdate { KeyUpdateRequest request_update }
<ku_msg_not_requested> ::= b"\x18\x00\x00\x01" <ku_update_not_requested>
<ku_msg_requested> ::= b"\x18\x00\x00\x01" <ku_update_requested>
<ku_update_not_requested> ::= b"\x00"
<ku_update_requested> ::= b"\x01"
<ku_nr_rec> ::= <ct_application_data> <rec_version_legacy> <ku_nr_ct>
<ku_nr_ct> ::= <ku_nr_ct_len> rb'[\x00-\xff]{16}'{q16(<ku_nr_ct_len>)} rb'[\x00-\xff]'{r16(<ku_nr_ct_len>)} := seal_hs_s(<ku_nr_inner>)
<ku_nr_ct_len> ::= <len16>
<ku_nr_inner> ::= <ku_msg_not_requested> := open_hs_s(<ku_nr_ct>)
where n16(<ku_nr_ct_len>) <= 16640
<ku_r_rec> ::= <ct_application_data> <rec_version_legacy> <ku_r_ct>
<ku_r_ct> ::= <ku_r_ct_len> rb'[\x00-\xff]{16}'{q16(<ku_r_ct_len>)} rb'[\x00-\xff]'{r16(<ku_r_ct_len>)} := seal_hs_s(<ku_r_inner>)
<ku_r_ct_len> ::= <len16>
<ku_r_inner> ::= <ku_msg_requested> := open_hs_s(<ku_r_ct>)
where n16(<ku_r_ct_len>) <= 16640

# protected alerts (6) and application data (the content is opaque to TLS, 5.2)
<salert_close_msg> ::= <alert_level_warning> <alert_close_notify>
<salert_close_rec> ::= <ct_application_data> <rec_version_legacy> <salert_close_ct>
<salert_close_ct> ::= <salert_close_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_close_ct_len>)} rb'[\x00-\xff]'{r16(<salert_close_ct_len>)} := seal_al_s(<salert_close_inner>)
<salert_close_ct_len> ::= <len16>
<salert_close_inner> ::= <salert_close_msg> := open_al_s(<salert_close_ct>)
where n16(<salert_close_ct_len>) <= 16640
<salert_user_canceled_msg> ::= <alert_level_warning> <alert_user_canceled>
<salert_user_canceled_rec> ::= <ct_application_data> <rec_version_legacy> <salert_user_canceled_ct>
<salert_user_canceled_ct> ::= <salert_user_canceled_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_user_canceled_ct_len>)} rb'[\x00-\xff]'{r16(<salert_user_canceled_ct_len>)} := seal_al_s(<salert_user_canceled_inner>)
<salert_user_canceled_ct_len> ::= <len16>
<salert_user_canceled_inner> ::= <salert_user_canceled_msg> := open_al_s(<salert_user_canceled_ct>)
where n16(<salert_user_canceled_ct_len>) <= 16640
<salert_fatal_msg> ::= <alert_level_fatal> <alert_description_fatal>
<salert_fatal_rec> ::= <ct_application_data> <rec_version_legacy> <salert_fatal_ct>
<salert_fatal_ct> ::= <salert_fatal_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_fatal_ct_len>)} rb'[\x00-\xff]'{r16(<salert_fatal_ct_len>)} := seal_al_s(<salert_fatal_inner>)
<salert_fatal_ct_len> ::= <len16>
<salert_fatal_inner> ::= <salert_fatal_msg> := open_al_s(<salert_fatal_ct>)
where n16(<salert_fatal_ct_len>) <= 16640
# SERVER DEVIATION alert_under_handshake_key (Mbed TLS 3.6.2): an alert the server protected with its handshake write key AFTER its Finished; 4.4.4 / 5.2 require the application traffic key. It is no tolerance (turn 6: the
# deviation does not keep any session from a feature: a fatal alert ends the session): the record derives as <salert_hskey_rec> (open_alh_s recovers its content under the superseded key) and the constraint
# alert_under_handshake_key_violation is always False, so the deviation is ONE named violation (finding key `constraint alert_under_handshake_key_violation(<salert_hskey_msg>)`) in every state that accepts an alert.
<salert_hskey_msg> ::= <alert_level_fatal> <alert_description_fatal>
<salert_hskey_rec> ::= <ct_application_data> <rec_version_legacy> <salert_hskey_ct>
<salert_hskey_ct> ::= <salert_hskey_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_hskey_ct_len>)} rb'[\x00-\xff]'{r16(<salert_hskey_ct_len>)} := seal_alh_s(<salert_hskey_inner>)
<salert_hskey_ct_len> ::= <len16>
<salert_hskey_inner> ::= <salert_hskey_msg> := open_alh_s(<salert_hskey_ct>)
where n16(<salert_hskey_ct_len>) <= 16640
where forall <m> in <salert_hskey_msg>: alert_under_handshake_key_violation(<m>)
# an error alert with ANOTHER description than the one 6.2 makes mandatory for the request: it is parsed (so that the deviation shows with the alert's description, not as a record that does not derive)
# and fails the constraint wrong_alert_description; one nonterminal per mandated description
<alert_other_than_unexpected_message> ::= rb'[\x00-\x09\x0b-\xff]'
<salert_other_unexpected_message_msg> ::= <alert_level_fatal> <alert_other_than_unexpected_message>
<salert_other_unexpected_message_rec> ::= <ct_application_data> <rec_version_legacy> <salert_other_unexpected_message_ct>
<salert_other_unexpected_message_ct> ::= <salert_other_unexpected_message_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_other_unexpected_message_ct_len>)} rb'[\x00-\xff]'{r16(<salert_other_unexpected_message_ct_len>)} := seal_al_s(<salert_other_unexpected_message_inner>)
<salert_other_unexpected_message_ct_len> ::= <len16>
<salert_other_unexpected_message_inner> ::= <salert_other_unexpected_message_msg> := open_al_s(<salert_other_unexpected_message_ct>)
where n16(<salert_other_unexpected_message_ct_len>) <= 16640
where forall <m> in <salert_other_unexpected_message_msg>: alert_must_be_unexpected_message(<m>)
<alert_other_than_illegal_parameter> ::= rb'[\x00-\x2e\x30-\xff]'
<salert_other_illegal_parameter_msg> ::= <alert_level_fatal> <alert_other_than_illegal_parameter>
<salert_other_illegal_parameter_rec> ::= <ct_application_data> <rec_version_legacy> <salert_other_illegal_parameter_ct>
<salert_other_illegal_parameter_ct> ::= <salert_other_illegal_parameter_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_other_illegal_parameter_ct_len>)} rb'[\x00-\xff]'{r16(<salert_other_illegal_parameter_ct_len>)} := seal_al_s(<salert_other_illegal_parameter_inner>)
<salert_other_illegal_parameter_ct_len> ::= <len16>
<salert_other_illegal_parameter_inner> ::= <salert_other_illegal_parameter_msg> := open_al_s(<salert_other_illegal_parameter_ct>)
where n16(<salert_other_illegal_parameter_ct_len>) <= 16640
where forall <m> in <salert_other_illegal_parameter_msg>: alert_must_be_illegal_parameter(<m>)
<alert_other_than_record_overflow> ::= rb'[\x00-\x15\x17-\xff]'
<salert_other_record_overflow_msg> ::= <alert_level_fatal> <alert_other_than_record_overflow>
<salert_other_record_overflow_rec> ::= <ct_application_data> <rec_version_legacy> <salert_other_record_overflow_ct>
<salert_other_record_overflow_ct> ::= <salert_other_record_overflow_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_other_record_overflow_ct_len>)} rb'[\x00-\xff]'{r16(<salert_other_record_overflow_ct_len>)} := seal_al_s(<salert_other_record_overflow_inner>)
<salert_other_record_overflow_ct_len> ::= <len16>
<salert_other_record_overflow_inner> ::= <salert_other_record_overflow_msg> := open_al_s(<salert_other_record_overflow_ct>)
where n16(<salert_other_record_overflow_ct_len>) <= 16640
where forall <m> in <salert_other_record_overflow_msg>: alert_must_be_record_overflow(<m>)
<alert_other_than_bad_record_mac> ::= rb'[\x00-\x13\x15-\xff]'
<salert_other_bad_record_mac_msg> ::= <alert_level_fatal> <alert_other_than_bad_record_mac>
<salert_other_bad_record_mac_rec> ::= <ct_application_data> <rec_version_legacy> <salert_other_bad_record_mac_ct>
<salert_other_bad_record_mac_ct> ::= <salert_other_bad_record_mac_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_other_bad_record_mac_ct_len>)} rb'[\x00-\xff]'{r16(<salert_other_bad_record_mac_ct_len>)} := seal_al_s(<salert_other_bad_record_mac_inner>)
<salert_other_bad_record_mac_ct_len> ::= <len16>
<salert_other_bad_record_mac_inner> ::= <salert_other_bad_record_mac_msg> := open_al_s(<salert_other_bad_record_mac_ct>)
where n16(<salert_other_bad_record_mac_ct_len>) <= 16640
where forall <m> in <salert_other_bad_record_mac_msg>: alert_must_be_bad_record_mac(<m>)
<alert_other_than_decrypt_error> ::= rb'[\x00-\x32\x34-\xff]'
<salert_other_decrypt_error_msg> ::= <alert_level_fatal> <alert_other_than_decrypt_error>
<salert_other_decrypt_error_rec> ::= <ct_application_data> <rec_version_legacy> <salert_other_decrypt_error_ct>
<salert_other_decrypt_error_ct> ::= <salert_other_decrypt_error_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_other_decrypt_error_ct_len>)} rb'[\x00-\xff]'{r16(<salert_other_decrypt_error_ct_len>)} := seal_al_s(<salert_other_decrypt_error_inner>)
<salert_other_decrypt_error_ct_len> ::= <len16>
<salert_other_decrypt_error_inner> ::= <salert_other_decrypt_error_msg> := open_al_s(<salert_other_decrypt_error_ct>)
where n16(<salert_other_decrypt_error_ct_len>) <= 16640
where forall <m> in <salert_other_decrypt_error_msg>: alert_must_be_decrypt_error(<m>)
<sa_fatal> ::= <Server:salert_fatal_rec> | <Server:salert_hskey_rec>
<sa_unexpected_message> ::= <Server:salert_unexpected_message_rec> | <Server:salert_other_unexpected_message_rec> | <Server:salert_hskey_rec>
<sa_illegal_parameter> ::= <Server:salert_illegal_parameter_rec> | <Server:salert_other_illegal_parameter_rec> | <Server:salert_hskey_rec>
<sa_record_overflow> ::= <Server:salert_record_overflow_rec> | <Server:salert_other_record_overflow_rec> | <Server:salert_hskey_rec>
<sa_bad_record_mac> ::= <Server:salert_bad_record_mac_rec> | <Server:salert_other_bad_record_mac_rec> | <Server:salert_hskey_rec>
<sa_decrypt_error> ::= <Server:salert_decrypt_error_rec> | <Server:salert_other_decrypt_error_rec> | <Server:salert_hskey_rec>
<sapp_msg> ::= b"\x17" rb'[\x00-\xff]'*      # the content-type octet 23, then the content: 5.4 zero-length application data is allowed (a repetition, not an empty-matching regex)
<sapp_rec> ::= <ct_application_data> <rec_version_legacy> <sapp_ct>
<sapp_ct> ::= <sapp_ct_len> rb'[\x00-\xff]{16}'{q16(<sapp_ct_len>)} rb'[\x00-\xff]'{r16(<sapp_ct_len>)} := seal_ap_s(<sapp_inner>)
<sapp_ct_len> ::= <len16>
<sapp_inner> ::= <sapp_msg> := open_ap_s(<sapp_ct>)
where n16(<sapp_ct_len>) <= 16640
where tlen(<sapp_msg>) <= 16385          # 5.4: TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets

# ===================== client protected messages =====================
<cfin_rec> ::= <ct_application_data> <rec_version_legacy> <cfin_ct>
<cfin_ct> ::= <cfin_ct_len> rb'[\x00-\xff]{16}'{q16(<cfin_ct_len>)} rb'[\x00-\xff]'{r16(<cfin_ct_len>)} := seal_hs_c(<cfin_inner>)
<cfin_ct_len> ::= <len16>
<cfin_inner> ::= <cfin_msg> := open_hs_c(<cfin_ct>)
<cfin_msg> ::= b"\x14" <cfin_hs_len> <cfin_verify_data>
<cfin_hs_len> ::= <len24>
<cfin_verify_data> ::= <verify_data> := SESS.finished_verify_data(True)
where <cfin_hs_len> == uint24(tlen(<cfin_verify_data>))

# TODO: RFC 9846 5.1 the client's own COALESCED and SPLIT flights, two forms built and measured, not delivered (turn 8 had them as alternatives of <state_client_flight_after_cr>; nearest nonterminal <state_client_flight_after_cr>):
#       <ccf_rec> (an empty Certificate and the Finished in ONE record: <ccf_msg> = <ccert_empty_msg> <cfin_ce_msg>, verify_data over the transcript that includes the constant empty Certificate) and <ccsplit_rec> (the valid Certificate split over TWO protected Handshake
#       records of one message, the second sealed with sequence number + 1; <ccsp1_rec> <ccsp2_rec>, then CertificateVerify and Finished in records of their own). Reason (1), request delays measured with the built forms: in the same-batch dev runs of 420 s (GnuTLS / Mbed TLS) the request
#       <ccf_rec> took a median of 718 / 715 ms and <ccsplit_rec> 669 / 516 ms (the plain <cfin_rec> 494 / 494 ms, <ccert_empty_rec> 512 / 339 ms), and in the harness's run of the delivery that had them the mean delays were 894 / 1020 / 873 ms for <ccf_rec> (GnuTLS / Mbed TLS / wolfSSL)
#       and 559 / 747 ms for <ccsplit_rec> (GnuTLS / Mbed TLS); that run's median request delay over all requests was 521 / 560 / 453 ms. Without the two forms the same-batch Mbed TLS median fell from 453 to 359 ms (GnuTLS 447 and 472 ms, within the +-100 ms the runs of one grammar swing).
#       The forms test the client's own record layer (no tested server sends coalesced or split records itself), so they were the first to go; the grammar is the file `dev/saved/grammar2.in.turn9-pre-ccf` (sources `dev/glue.py`: finished_after_empty_cert, ccert_part, seal_hs2_c).
# 4.4.2 client Certificate: an empty certificate_list when declining; the context echoes the CertificateRequest's
<ccert_empty_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_empty_ct>
<ccert_empty_ct> ::= <ccert_empty_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_empty_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_empty_ct_len>)} := seal_hs_c(<ccert_empty_inner>)
<ccert_empty_ct_len> ::= <len16>
<ccert_empty_inner> ::= <ccert_empty_msg> := open_hs_c(<ccert_empty_ct>)
<ccert_empty_msg> ::= b"\x0b" <ccert_hs_len> <ccert_ctx_len> <ccert_list_len>
<ccert_hs_len> ::= <len24>
<ccert_ctx_len> ::= b"\x00"      # 4.4.2: certificate_request_context is zero length in the handshake (the CertificateRequest's is, 4.3.2: <cr_ok>); a CertificateRequest after the handshake is a TODO, so no non-empty context is echoed
<ccert_list_len> ::= b"\x00\x00\x00"
where <ccert_hs_len> == uint24(tlen(<ccert_empty_msg>) - 4)

# configured (valid) client certificate: the value the server checks against its trust configuration
<ccert_valid_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_valid_ct>
<ccert_valid_ct> ::= <ccert_valid_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_valid_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_valid_ct_len>)} := seal_hs_c(<ccert_valid_inner>)
<ccert_valid_ct_len> ::= <len16>
<ccert_valid_inner> ::= <ccert_valid_msg> := open_hs_c(<ccert_valid_ct>)
<ccert_valid_msg> ::= b"\x0b" <ccert_v_hs_len> <ccert_v_ctx_len> <ccert_v_list_len> <ccert_v_data_len> <ccert_v_data> <ccert_v_exts_len>
<ccert_v_data_len> ::= <len24>
<ccert_v_data> ::= rb'[\x00-\xff]+' := client_cert_der()
<ccert_v_exts_len> ::= b"\x00\x00"      # no entry extension (see the TODO in the omissions block)
<ccert_v_hs_len> ::= <len24>
<ccert_v_ctx_len> ::= b"\x00"      # 4.4.2: certificate_request_context is zero length in the handshake (the CertificateRequest's is, 4.3.2: <cr_ok>); a CertificateRequest after the handshake is a TODO, so no non-empty context is echoed
<ccert_v_list_len> ::= <len24>
where <ccert_v_hs_len> == uint24(tlen(<ccert_valid_msg>) - 4)
where forall <m> in <ccert_valid_msg>: cr_flight_ok(<m>)
where <ccert_v_list_len> == uint24(tlen(<ccert_v_data_len>) + tlen(<ccert_v_data>) + 2)
where <ccert_v_data_len> == uint24(tlen(<ccert_v_data>))
# wrong value: a certificate the server cannot validate
<ccert_wrong_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_wrong_ct>
<ccert_wrong_ct> ::= <ccert_wrong_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_wrong_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_wrong_ct_len>)} := seal_hs_c(<ccert_wrong_inner>)
<ccert_wrong_ct_len> ::= <len16>
<ccert_wrong_inner> ::= <ccert_wrong_msg> := open_hs_c(<ccert_wrong_ct>)
<ccert_wrong_msg> ::= b"\x0b" <ccert_w_hs_len> <ccert_w_ctx_len> <ccert_w_list_len> <ccert_w_data_len> <ccert_w_data> <ccert_w_exts_len>
<ccert_w_hs_len> ::= <len24>
<ccert_w_ctx_len> ::= b"\x00"      # 4.4.2: certificate_request_context is zero length in the handshake (the CertificateRequest's is, 4.3.2: <cr_ok>); a CertificateRequest after the handshake is a TODO, so no non-empty context is echoed
<ccert_w_list_len> ::= <len24>
<ccert_w_data_len> ::= <len24>
<ccert_w_data> ::= rb'[\x00-\xff]+' := client_cert_wrong_der()
<ccert_w_exts_len> ::= b"\x00\x00"
where <ccert_w_hs_len> == uint24(tlen(<ccert_wrong_msg>) - 4)
where <ccert_w_list_len> == uint24(tlen(<ccert_w_data_len>) + tlen(<ccert_w_data>) + 2)
where <ccert_w_data_len> == uint24(tlen(<ccert_w_data>))

# 4.4.3 client CertificateVerify
<ccv_rec> ::= <ct_application_data> <rec_version_legacy> <ccv_ct>
<ccv_ct> ::= <ccv_ct_len> rb'[\x00-\xff]{16}'{q16(<ccv_ct_len>)} rb'[\x00-\xff]'{r16(<ccv_ct_len>)} := seal_hs_c(<ccv_inner>)
<ccv_ct_len> ::= <len16>
<ccv_inner> ::= <ccv_msg> := open_hs_c(<ccv_ct>)
<ccv_msg> ::= b"\x0f" <ccv_hs_len> <ccv_scheme> <ccv_sig_len> <ccv_sig>
<ccv_hs_len> ::= <len24>
<ccv_scheme> ::= rb'[\x00-\xff]{2}' := client_scheme_bytes()
<ccv_sig_len> ::= <len16>
<ccv_sig> ::= rb'[\x00-\xff]+' := SESS.client_cv_signature()
where <ccv_hs_len> == uint24(tlen(<ccv_msg>) - 4)
where <ccv_sig_len> == uint16(tlen(<ccv_sig>))
where forall <m> in <ccv_msg>: ccv_scheme_listed(<m>)

<calert_close_msg> ::= <alert_level_warning> <alert_close_notify>
<calert_close_rec> ::= <ct_application_data> <rec_version_legacy> <calert_close_ct>
<calert_close_ct> ::= <calert_close_ct_len> rb'[\x00-\xff]{16}'{q16(<calert_close_ct_len>)} rb'[\x00-\xff]'{r16(<calert_close_ct_len>)} := seal_al_c(<calert_close_inner>)
<calert_close_ct_len> ::= <len16>
<calert_close_inner> ::= <calert_close_msg> := open_al_c(<calert_close_ct>)
<capp_msg> ::= rb'[\x00-\xff]{1,256}'      # 5.4: TLSInnerPlaintext (content, type, padding) of at most 2^14 + 1 octets
<capp_rec> ::= <ct_application_data> <rec_version_legacy> <capp_ct>
<capp_ct> ::= <capp_ct_len> rb'[\x00-\xff]{16}'{q16(<capp_ct_len>)} rb'[\x00-\xff]'{r16(<capp_ct_len>)} := seal_ap_c(<capp_inner>)
<capp_ct_len> ::= <len16>
<capp_inner> ::= <capp_msg> := open_ap_c(<capp_ct>)
# 5.4: application data with padding (zero octets after the content type) and zero-length application data
<capp_padded_rec> ::= <ct_application_data> <rec_version_legacy> <capp_padded_ct>
<capp_padded_ct> ::= <capp_padded_ct_len> rb'[\x00-\xff]{16}'{q16(<capp_padded_ct_len>)} rb'[\x00-\xff]'{r16(<capp_padded_ct_len>)} := seal_ap_c_padded(<capp_padded_inner>)
<capp_padded_ct_len> ::= <len16>
<capp_padded_inner> ::= <capp_padded_msg> := open_ap_c_padded(<capp_padded_ct>)
<capp_padded_msg> ::= rb'[\x00-\xff]{0,128}[\x01-\xff]' rb'\x00{1,128}'      # content, then padding: together at most 2^14 octets
<capp_zero_rec> ::= <ct_application_data> <rec_version_legacy> <capp_zero_ct>
<capp_zero_ct> ::= <capp_zero_ct_len> rb'[\x00-\xff]{16}'{q16(<capp_zero_ct_len>)} rb'[\x00-\xff]'{r16(<capp_zero_ct_len>)} := seal_ap_c_zero(<capp_zero_inner>)
<capp_zero_ct_len> ::= <len16>
<capp_zero_inner> ::= <capp_zero_marker> := open_ap_c_zero(<capp_zero_ct>)
<capp_zero_marker> ::= b"\x00"
# 6.1 user_canceled (warning), followed by close_notify; 6.2 error alerts sent by the client
<calert_user_canceled_msg> ::= <alert_level_warning> <alert_user_canceled>
<calert_user_canceled_rec> ::= <ct_application_data> <rec_version_legacy> <calert_user_canceled_ct>
<calert_user_canceled_ct> ::= <calert_user_canceled_ct_len> rb'[\x00-\xff]{16}'{q16(<calert_user_canceled_ct_len>)} rb'[\x00-\xff]'{r16(<calert_user_canceled_ct_len>)} := seal_al_c(<calert_user_canceled_inner>)
<calert_user_canceled_ct_len> ::= <len16>
<calert_user_canceled_inner> ::= <calert_user_canceled_msg> := open_al_c(<calert_user_canceled_ct>)
# 6.1: close_notify MUST be sent with AlertLevel=warning: one with level fatal breaks it (the spec makes no reaction mandatory: every reply)
<calert_closelvl_msg> ::= <alert_level_fatal> <alert_close_notify>
<calert_closelvl_rec> ::= <ct_application_data> <rec_version_legacy> <calert_closelvl_ct>
<calert_closelvl_ct> ::= <calert_closelvl_ct_len> rb'[\x00-\xff]{16}'{q16(<calert_closelvl_ct_len>)} rb'[\x00-\xff]'{r16(<calert_closelvl_ct_len>)} := seal_al_c(<calert_closelvl_inner>)
<calert_closelvl_ct_len> ::= <len16>
<calert_closelvl_inner> ::= <calert_closelvl_msg> := open_al_c(<calert_closelvl_ct>)
<ex_close_wrong_level> ::= <Client:calert_closelvl_rec> <state_ku_violation_reply>
<calert_fatal_msg> ::= <alert_level_fatal> <alert_description_sent>
<calert_fatal_rec> ::= <ct_application_data> <rec_version_legacy> <calert_fatal_ct>
<calert_fatal_ct> ::= <calert_fatal_ct_len> rb'[\x00-\xff]{16}'{q16(<calert_fatal_ct_len>)} rb'[\x00-\xff]'{r16(<calert_fatal_ct_len>)} := seal_al_c(<calert_fatal_inner>)
<calert_fatal_ct_len> ::= <len16>
<calert_fatal_inner> ::= <calert_fatal_msg> := open_al_c(<calert_fatal_ct>)
<alert_description_sent> ::= <alert_unexpected_message> | <alert_bad_record_mac> | <alert_record_overflow> | <alert_handshake_failure> | <alert_bad_certificate> | <alert_unsupported_certificate> | <alert_certificate_revoked> | <alert_certificate_expired> | <alert_certificate_unknown> | <alert_illegal_parameter> | <alert_unknown_ca> | <alert_access_denied> | <alert_decode_error> | <alert_decrypt_error> | <alert_protocol_version> | <alert_insufficient_security> | <alert_internal_error> | <alert_inappropriate_fallback> | <alert_missing_extension> | <alert_unsupported_extension> | <alert_unknown_psk_identity> | <alert_certificate_required> | <alert_general_error> | <alert_no_application_protocol>
# 4.2.2: a ClientHello after the handshake: "if a server has negotiated TLS 1.3 and receives a ClientHello at any other time, it MUST terminate the connection with an unexpected_message alert"
<late_ch_rec> ::= <ct_application_data> <rec_version_legacy> <late_ch_ct>
<late_ch_ct> ::= <late_ch_ct_len> rb'[\x00-\xff]{16}'{q16(<late_ch_ct_len>)} rb'[\x00-\xff]'{r16(<late_ch_ct_len>)} := seal_hs_c(<late_ch_inner>)
<late_ch_ct_len> ::= <len16>
<late_ch_inner> ::= <late_ch_msg> := open_hs_c(<late_ch_ct>)
<late_ch_msg> ::= b"\x01\x00\x00\x32\x03\x03" <late_ch_random> b"\x00\x00\x02\x13\x01\x01\x00\x00\x07\x00\x2b\x00\x03\x02\x03\x04"
<late_ch_random> ::= <random32>
<salert_unexpected_message_msg> ::= <alert_level_fatal> <alert_unexpected_message>
<salert_unexpected_message_rec> ::= <ct_application_data> <rec_version_legacy> <salert_unexpected_message_ct>
<salert_unexpected_message_ct> ::= <salert_unexpected_message_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_unexpected_message_ct_len>)} rb'[\x00-\xff]'{r16(<salert_unexpected_message_ct_len>)} := seal_al_s(<salert_unexpected_message_inner>)
<salert_unexpected_message_ct_len> ::= <len16>
<salert_unexpected_message_inner> ::= <salert_unexpected_message_msg> := open_al_s(<salert_unexpected_message_ct>)
where n16(<salert_unexpected_message_ct_len>) <= 16640
# 4.6.3 KeyUpdate with an invalid request_update value: the receiver MUST terminate the connection with an illegal_parameter alert
<cku_bad_rec> ::= <ct_application_data> <rec_version_legacy> <cku_bad_ct>
<cku_bad_ct> ::= <cku_bad_ct_len> rb'[\x00-\xff]{16}'{q16(<cku_bad_ct_len>)} rb'[\x00-\xff]'{r16(<cku_bad_ct_len>)} := seal_hs_c(<cku_bad_inner>)
<cku_bad_ct_len> ::= <len16>
<cku_bad_inner> ::= <cku_bad_msg> := open_hs_c(<cku_bad_ct>)
<cku_bad_msg> ::= b"\x18\x00\x00\x01" <ku_bad_value>
<ku_bad_value> ::= b"\x02" | b"\x03" | b"\xff"
<salert_illegal_parameter_msg> ::= <alert_level_fatal> <alert_illegal_parameter>
<salert_illegal_parameter_rec> ::= <ct_application_data> <rec_version_legacy> <salert_illegal_parameter_ct>
<salert_illegal_parameter_ct> ::= <salert_illegal_parameter_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_illegal_parameter_ct_len>)} rb'[\x00-\xff]'{r16(<salert_illegal_parameter_ct_len>)} := seal_al_s(<salert_illegal_parameter_inner>)
<salert_illegal_parameter_ct_len> ::= <len16>
<salert_illegal_parameter_inner> ::= <salert_illegal_parameter_msg> := open_al_s(<salert_illegal_parameter_ct>)
where n16(<salert_illegal_parameter_ct_len>) <= 16640
# 4.6.3 KeyUpdate sent by the client
<cku_nr_rec> ::= <ct_application_data> <rec_version_legacy> <cku_nr_ct>
<cku_nr_ct> ::= <cku_nr_ct_len> rb'[\x00-\xff]{16}'{q16(<cku_nr_ct_len>)} rb'[\x00-\xff]'{r16(<cku_nr_ct_len>)} := seal_hs_c(<cku_nr_inner>)
<cku_nr_ct_len> ::= <len16>
<cku_nr_inner> ::= <cku_nr_msg> := open_hs_c(<cku_nr_ct>)
<cku_nr_msg> ::= b"\x18\x00\x00\x01" <ku_update_not_requested>
<cku_r_rec> ::= <ct_application_data> <rec_version_legacy> <cku_r_ct>
<cku_r_ct> ::= <cku_r_ct_len> rb'[\x00-\xff]{16}'{q16(<cku_r_ct_len>)} rb'[\x00-\xff]'{r16(<cku_r_ct_len>)} := seal_hs_c(<cku_r_inner>)
<cku_r_ct_len> ::= <len16>
<cku_r_inner> ::= <cku_r_msg> := open_hs_c(<cku_r_ct>)
<cku_r_msg> ::= b"\x18\x00\x00\x01" <ku_update_requested>

# ===================== second ClientHello after a HelloRetryRequest (4.1.2, C5): the first one, but key_share for the selected group =====================
#CH2BEGIN
<ch2_rec> ::= <ct_handshake> <rec_version_legacy> <ch2_rec_len> <ch2_hs>             # 5.1 a second ClientHello's record has version 0x0303 (C140)
<ch2_rec_len> ::= <len16>
<ch2_hs> ::= b"\x01" <ch2_hs_len> <ch2_body>
<ch2_hs_len> ::= <len24>
<ch2_body> ::= <ch2_legacy_version> <ch2_random> <ch2_session_id> <ch2_cipher_suites> <ch2_compression> <ch2_extensions>
<ch2_legacy_version> ::= b"\x03\x03"
<ch2_random> ::= <random32>
<ch2_session_id> ::= b"\x00" | b"\x20" rb'[\x00-\xff]{32}'
<ch2_cipher_suites> ::= rb'[\x00-\xff]+'
<ch2_compression> ::= b"\x01\x00"
<ch2_extensions> ::= <ch2_ext_len> <ch2_ext_before> <ch2_ext_key_share> <ch2_ext_after> <ch2_cookie_part>
<ch2_ext_len> ::= <len16>
# the first ClientHello's other extensions are repeated (4.2.2: the second ClientHello keeps them, only key_share, cookie, early_data and pre_shared_key may change): a repetition of
# extension items (type, length, data; never key_share or cookie, which have their own parts here); the values come from the first ClientHello (where equalities below)
<ch2_ext_before> ::= <ch2_ext_item>*
<ch2_ext_after> ::= <ch2_ext_item>*
<ch2_ext_item> ::= <ch2_ext_item_type> <ext_data>      # 16-octet chunks + remainder: fewer nodes to parse for the equalities below (measured on GnuTLS, <ch2psk_rec>: per-octet repetition 0.8 s, one regex terminal for the data 3.0 s, chunks 0.4 s; the cookie of wolfSSL adds about 2 s)
<ch2_ext_item_type> ::= rb'(\x00[\x00-\x28\x2b\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'      # not pre_shared_key (0x29), early_data (0x2a), cookie (0x2c), key_share (0x33): parts of their own
<ch2_cookie_part> ::= <ext_cookie_hrr>*      # 4.3.2 the cookie extension of the HelloRetryRequest (<ext_cookie_hrr>, the rule the received cookie uses), copied by the equality below; a repetition: absent when the HelloRetryRequest had none
# TODO: RFC 9846 4.2.2 / 4.3.2 a HelloRetryRequest WITH a cookie is never provoked in the live sessions (nearest nonterminal <ch2_cookie_part>): wolfSSL has it with its option -J, but with -J every handshake starts with an HRR and in turn 5 all three verify runs (wolfSSL with -J in a quarter of its starts, as the harness runs them) ended after 100-210 s
# with 'campaign ends: StepException: Cannot find DerivationTree(<ch2_rec> ... in parent.children' (Fandango 1.3.2: the equality fix of <ch2_cookie_part> against a cookie that changes from session to session
# leaves stale trees; reason 1: the form that derives the echo needs the equality, a dedicated cookie item without inner where, a single terminal for the cookie and 16-octet chunks were measured too: the dev runs with them crashed or were slower). wolfSSL runs without -J.

<ch2_ext_key_share> ::= <et_key_share> <ext_len> <ch2_ks_list_len> <ch2_ks_group> <ch2_ks_key_len> <ch2_ks_key>
<ch2_ks_list_len> ::= <len16>
<ch2_ks_group> ::= rb'[\x00-\xff]{2}'
<ch2_ks_key_len> ::= <len16>
<ch2_ks_key> ::= rb'[\x00-\xff]+' := gen_hrr_keyshare()
where <ch2_rec_len> == uint16(tlen(<ch2_hs>))
where <ch2_hs_len> == uint24(tlen(<ch2_body>))
where <ch2_ext_len> == uint16(tlen(<ch2_extensions>) - 2)
where forall <e> in <ch2_ext_key_share>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ch2_ks_list_len> == uint16(tlen(<ch2_ext_key_share>) - 6)
where <ch2_ks_key_len> == uint16(tlen(<ch2_ks_key>))
where <ch2_random> == ch_random_bytes()
where <ch2_session_id> == ch_sid_field()
where <ch2_cipher_suites> == ch_suites_field()
where <ch2_ext_before> == ch_ext_split_now(0)
where <ch2_ext_after> == ch_ext_split_now(1)
where <ch2_cookie_part> == hrr_cookie_ext_now()
where <ch2_ks_group> == hrr_group_now()
#CH2END
# TODO: RFC 9846 4.2.2 / 4.3.2 the request that breaks "the client MUST copy the cookie into its second ClientHello" (a second ClientHello WITHOUT the cookie of the HelloRetryRequest); nearest nonterminal <state_start_hrr_b>
#       (<ex_ch2> is the valid one). The requirement applies only after a HelloRetryRequest that carried a cookie; without a cookie the request equals the one <ex_ch2> sends, and two exchanges with the same client message and two reply states
#       parse a session two ways. Forms tried (turn 4-6): (1) a boolean `where hrr_has_cookie()` on the sent message: false for every generation with a cookie-less HRR (all three servers send none), the campaign stops
#       (StepException, Cannot find DerivationTree(<bad2_nocookie_rec> ...); (2) separate HelloRetryRequest rules with and without a cookie (<hrrc_msg>, <ex_ch_hrrc>): two exchanges that start with the same ClientHello and differ in the HRR
#       type: GrammarWalkError on the HRR path (wolfSSL, ~100 s); (3) wolfSSL `-J` (a cookie in every HRR) so that the request is distinguishable: every harness-like run (3 of 3, 100-210 s) ended with StepException on <ch2_rec>
#       (Fandango 1.3.2 fix_individual / get_replacements on a stale tree, only when the cookie differs per session); (4) turn 7: the HelloRetryRequest with a cookie as its own reply nonterminal (<hrrc_rec> / <hrrc_msg> with a mandatory <ext_cookie_hrr>, next to <hrr_rec> without one:
#       the replies differ in their syntax, so no session parses two ways: ambiguity_check.py reports none), the state after it (<state_start_hrrc> with <ex_ch2c>, the second ClientHello with a mandatory cookie copy, and <ex_bad2_nocookie>, the second ClientHello without it), the alternative in
#       the fourteen reply states and the same split of the plaintext HelloRetryRequest parts: it parses and ran without GrammarWalkError or StepException in 420 s runs on the three servers (none sends a cookie, so the states were never entered), but it costs request time: median reply-to-request
#       delay, same dev conditions (three runs in parallel, 420 s): GnuTLS / wolfSSL / Mbed TLS 516 / 404 / 447 ms against 568 / 364 / 399 ms for the same grammar without these states (the GnuTLS values are within the noise of that run pair) and 545 / 345 / 368 ms for the grammar of turn 6; the wolfSSL and
#       Mbed TLS medians of the reviewer (504 ms on Mbed TLS) leave no room for that. Reason (1): Fandango cannot express it so that no session parses two ways, the campaign survives and the median stays under 500 ms.
<bad2_random_rec> ::= <ct_handshake> <rec_version_legacy> <bad2_random_rec_len> <bad2_random_hs>             # 5.1 a second ClientHello's record has version 0x0303 (C140)
<bad2_random_rec_len> ::= <len16>
<bad2_random_hs> ::= b"\x01" <bad2_random_hs_len> <bad2_random_body>
<bad2_random_hs_len> ::= <len24>
<bad2_random_body> ::= <bad2_random_legacy_version> <bad2_random_random> <bad2_random_session_id> <bad2_random_cipher_suites> <bad2_random_compression> <bad2_random_extensions>
<bad2_random_legacy_version> ::= b"\x03\x03"
<bad2_random_random> ::= <random32>
<bad2_random_session_id> ::= b"\x00" | b"\x20" rb'[\x00-\xff]{32}'
<bad2_random_cipher_suites> ::= rb'[\x00-\xff]+'
<bad2_random_compression> ::= b"\x01\x00"
<bad2_random_extensions> ::= <bad2_random_ext_len> <bad2_random_ext_before> <bad2_random_ext_key_share> <bad2_random_ext_after> <bad2_random_cookie_part>
<bad2_random_ext_len> ::= <len16>
# the first ClientHello's other extensions are repeated (4.2.2: the second ClientHello keeps them, only key_share, cookie, early_data and pre_shared_key may change): a repetition of
# extension items (type, length, data; never key_share or cookie, which have their own parts here); the values come from the first ClientHello (where equalities below)
<bad2_random_ext_before> ::= <bad2_random_ext_item>*
<bad2_random_ext_after> ::= <bad2_random_ext_item>*
<bad2_random_ext_item> ::= <bad2_random_ext_item_type> <ext_data>      # 16-octet chunks + remainder: fewer nodes to parse for the equalities below (measured on GnuTLS, <ch2psk_rec>: per-octet repetition 0.8 s, one regex terminal for the data 3.0 s, chunks 0.4 s; the cookie of wolfSSL adds about 2 s)
<bad2_random_ext_item_type> ::= rb'(\x00[\x00-\x28\x2b\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'      # not pre_shared_key (0x29), early_data (0x2a), cookie (0x2c), key_share (0x33): parts of their own
<bad2_random_cookie_part> ::= <ext_cookie_hrr>*      # 4.3.2 the cookie extension of the HelloRetryRequest (<ext_cookie_hrr>, the rule the received cookie uses), copied by the equality below; a repetition: absent when the HelloRetryRequest had none
# TODO: RFC 9846 4.2.2 / 4.3.2 a HelloRetryRequest WITH a cookie is never provoked in the live sessions (nearest nonterminal <bad2_random_cookie_part>): wolfSSL has it with its option -J, but with -J every handshake starts with an HRR and in turn 5 all three verify runs (wolfSSL with -J in a quarter of its starts, as the harness runs them) ended after 100-210 s
# with 'campaign ends: StepException: Cannot find DerivationTree(<bad2_random_rec> ... in parent.children' (Fandango 1.3.2: the equality fix of <bad2_random_cookie_part> against a cookie that changes from session to session
# leaves stale trees; reason 1: the form that derives the echo needs the equality, a dedicated cookie item without inner where, a single terminal for the cookie and 16-octet chunks were measured too: the dev runs with them crashed or were slower). wolfSSL runs without -J.

<bad2_random_ext_key_share> ::= <et_key_share> <ext_len> <bad2_random_ks_list_len> <bad2_random_ks_group> <bad2_random_ks_key_len> <bad2_random_ks_key>
<bad2_random_ks_list_len> ::= <len16>
<bad2_random_ks_group> ::= rb'[\x00-\xff]{2}'
<bad2_random_ks_key_len> ::= <len16>
<bad2_random_ks_key> ::= rb'[\x00-\xff]+' := gen_hrr_keyshare()
where <bad2_random_rec_len> == uint16(tlen(<bad2_random_hs>))
where <bad2_random_hs_len> == uint24(tlen(<bad2_random_body>))
where <bad2_random_ext_len> == uint16(tlen(<bad2_random_extensions>) - 2)
where forall <e> in <bad2_random_ext_key_share>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <bad2_random_ks_list_len> == uint16(tlen(<bad2_random_ext_key_share>) - 6)
where <bad2_random_ks_key_len> == uint16(tlen(<bad2_random_ks_key>))
where <bad2_random_random> == ch_random_bytes()
where <bad2_random_session_id> == ch_sid_field()
where <bad2_random_cipher_suites> == ch_suites_field()
where <bad2_random_ext_before> == ch_ext_split_now(0)
where <bad2_random_ext_after> == ch_ext_split_now(1)
where <bad2_random_cookie_part> == hrr_cookie_ext_now()
where <bad2_random_ks_group> == hrr_group_now()

<bad2_group_rec> ::= <ct_handshake> <rec_version_legacy> <bad2_group_rec_len> <bad2_group_hs>             # 5.1 a second ClientHello's record has version 0x0303 (C140)
<bad2_group_rec_len> ::= <len16>
<bad2_group_hs> ::= b"\x01" <bad2_group_hs_len> <bad2_group_body>
<bad2_group_hs_len> ::= <len24>
<bad2_group_body> ::= <bad2_group_legacy_version> <bad2_group_random> <bad2_group_session_id> <bad2_group_cipher_suites> <bad2_group_compression> <bad2_group_extensions>
<bad2_group_legacy_version> ::= b"\x03\x03"
<bad2_group_random> ::= <random32>
<bad2_group_session_id> ::= b"\x00" | b"\x20" rb'[\x00-\xff]{32}'
<bad2_group_cipher_suites> ::= rb'[\x00-\xff]+'
<bad2_group_compression> ::= b"\x01\x00"
<bad2_group_extensions> ::= <bad2_group_ext_len> <bad2_group_ext_before> <bad2_group_ext_key_share> <bad2_group_ext_after> <bad2_group_cookie_part>
<bad2_group_ext_len> ::= <len16>
# the first ClientHello's other extensions are repeated (4.2.2: the second ClientHello keeps them, only key_share, cookie, early_data and pre_shared_key may change): a repetition of
# extension items (type, length, data; never key_share or cookie, which have their own parts here); the values come from the first ClientHello (where equalities below)
<bad2_group_ext_before> ::= <bad2_group_ext_item>*
<bad2_group_ext_after> ::= <bad2_group_ext_item>*
<bad2_group_ext_item> ::= <bad2_group_ext_item_type> <ext_data>      # 16-octet chunks + remainder: fewer nodes to parse for the equalities below (measured on GnuTLS, <ch2psk_rec>: per-octet repetition 0.8 s, one regex terminal for the data 3.0 s, chunks 0.4 s; the cookie of wolfSSL adds about 2 s)
<bad2_group_ext_item_type> ::= rb'(\x00[\x00-\x28\x2b\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'      # not pre_shared_key (0x29), early_data (0x2a), cookie (0x2c), key_share (0x33): parts of their own
<bad2_group_cookie_part> ::= <ext_cookie_hrr>*      # 4.3.2 the cookie extension of the HelloRetryRequest (<ext_cookie_hrr>, the rule the received cookie uses), copied by the equality below; a repetition: absent when the HelloRetryRequest had none
# TODO: RFC 9846 4.2.2 / 4.3.2 a HelloRetryRequest WITH a cookie is never provoked in the live sessions (nearest nonterminal <bad2_group_cookie_part>): wolfSSL has it with its option -J, but with -J every handshake starts with an HRR and in turn 5 all three verify runs (wolfSSL with -J in a quarter of its starts, as the harness runs them) ended after 100-210 s
# with 'campaign ends: StepException: Cannot find DerivationTree(<bad2_group_rec> ... in parent.children' (Fandango 1.3.2: the equality fix of <bad2_group_cookie_part> against a cookie that changes from session to session
# leaves stale trees; reason 1: the form that derives the echo needs the equality, a dedicated cookie item without inner where, a single terminal for the cookie and 16-octet chunks were measured too: the dev runs with them crashed or were slower). wolfSSL runs without -J.

<bad2_group_ext_key_share> ::= <et_key_share> <ext_len> <bad2_group_ks_list_len> <bad2_group_ks_group> <bad2_group_ks_key_len> <bad2_group_ks_key>
<bad2_group_ks_list_len> ::= <len16>
<bad2_group_ks_group> ::= rb'[\x00-\xff]{2}'
<bad2_group_ks_key_len> ::= <len16>
<bad2_group_ks_key> ::= rb'[\x00-\xff]+' := gen_other_keyshare()
where <bad2_group_rec_len> == uint16(tlen(<bad2_group_hs>))
where <bad2_group_hs_len> == uint24(tlen(<bad2_group_body>))
where <bad2_group_ext_len> == uint16(tlen(<bad2_group_extensions>) - 2)
where forall <e> in <bad2_group_ext_key_share>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <bad2_group_ks_list_len> == uint16(tlen(<bad2_group_ext_key_share>) - 6)
where <bad2_group_ks_key_len> == uint16(tlen(<bad2_group_ks_key>))
where <bad2_group_random> == ch_random_bytes()
where <bad2_group_session_id> == ch_sid_field()
where <bad2_group_cipher_suites> == ch_suites_field()
where <bad2_group_ext_before> == ch_ext_split_now(0)
where <bad2_group_ext_after> == ch_ext_split_now(1)
where <bad2_group_cookie_part> == hrr_cookie_ext_now()
where <bad2_group_ks_group> == other_group_bytes()

<bad2_early_rec> ::= <ct_handshake> <rec_version_legacy> <bad2_early_rec_len> <bad2_early_hs>             # 5.1 a second ClientHello's record has version 0x0303 (C140)
<bad2_early_rec_len> ::= <len16>
<bad2_early_hs> ::= b"\x01" <bad2_early_hs_len> <bad2_early_body>
<bad2_early_hs_len> ::= <len24>
<bad2_early_body> ::= <bad2_early_legacy_version> <bad2_early_random> <bad2_early_session_id> <bad2_early_cipher_suites> <bad2_early_compression> <bad2_early_extensions>
<bad2_early_legacy_version> ::= b"\x03\x03"
<bad2_early_random> ::= <random32>
<bad2_early_session_id> ::= b"\x00" | b"\x20" rb'[\x00-\xff]{32}'
<bad2_early_cipher_suites> ::= rb'[\x00-\xff]+'
<bad2_early_compression> ::= b"\x01\x00"
<bad2_early_extensions> ::= <bad2_early_ext_len> <bad2_early_ext_before> <bad2_early_ext_key_share> <bad2_early_ext_after> <bad2_early_early> <bad2_early_cookie_part>
<bad2_early_ext_len> ::= <len16>
# the first ClientHello's other extensions are repeated (4.2.2: the second ClientHello keeps them, only key_share, cookie, early_data and pre_shared_key may change): a repetition of
# extension items (type, length, data; never key_share or cookie, which have their own parts here); the values come from the first ClientHello (where equalities below)
<bad2_early_ext_before> ::= <bad2_early_ext_item>*
<bad2_early_ext_after> ::= <bad2_early_ext_item>*
<bad2_early_ext_item> ::= <bad2_early_ext_item_type> <ext_data>      # 16-octet chunks + remainder: fewer nodes to parse for the equalities below (measured on GnuTLS, <ch2psk_rec>: per-octet repetition 0.8 s, one regex terminal for the data 3.0 s, chunks 0.4 s; the cookie of wolfSSL adds about 2 s)
<bad2_early_ext_item_type> ::= rb'(\x00[\x00-\x28\x2b\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'      # not pre_shared_key (0x29), early_data (0x2a), cookie (0x2c), key_share (0x33): parts of their own
<bad2_early_cookie_part> ::= <ext_cookie_hrr>*      # 4.3.2 the cookie extension of the HelloRetryRequest (<ext_cookie_hrr>, the rule the received cookie uses), copied by the equality below; a repetition: absent when the HelloRetryRequest had none
# TODO: RFC 9846 4.2.2 / 4.3.2 a HelloRetryRequest WITH a cookie is never provoked in the live sessions (nearest nonterminal <bad2_early_cookie_part>): wolfSSL has it with its option -J, but with -J every handshake starts with an HRR and in turn 5 all three verify runs (wolfSSL with -J in a quarter of its starts, as the harness runs them) ended after 100-210 s
# with 'campaign ends: StepException: Cannot find DerivationTree(<bad2_early_rec> ... in parent.children' (Fandango 1.3.2: the equality fix of <bad2_early_cookie_part> against a cookie that changes from session to session
# leaves stale trees; reason 1: the form that derives the echo needs the equality, a dedicated cookie item without inner where, a single terminal for the cookie and 16-octet chunks were measured too: the dev runs with them crashed or were slower). wolfSSL runs without -J.

<bad2_early_ext_key_share> ::= <et_key_share> <ext_len> <bad2_early_ks_list_len> <bad2_early_ks_group> <bad2_early_ks_key_len> <bad2_early_ks_key>
<bad2_early_ks_list_len> ::= <len16>
<bad2_early_ks_group> ::= rb'[\x00-\xff]{2}'
<bad2_early_ks_key_len> ::= <len16>
<bad2_early_ks_key> ::= rb'[\x00-\xff]+' := gen_hrr_keyshare()
where <bad2_early_rec_len> == uint16(tlen(<bad2_early_hs>))
where <bad2_early_hs_len> == uint24(tlen(<bad2_early_body>))
where <bad2_early_ext_len> == uint16(tlen(<bad2_early_extensions>) - 2)
where forall <e> in <bad2_early_ext_key_share>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <bad2_early_ks_list_len> == uint16(tlen(<bad2_early_ext_key_share>) - 6)
where <bad2_early_ks_key_len> == uint16(tlen(<bad2_early_ks_key>))
where <bad2_early_random> == ch_random_bytes()
where <bad2_early_session_id> == ch_sid_field()
where <bad2_early_cipher_suites> == ch_suites_field()
where <bad2_early_ext_before> == ch_ext_split_now(0)
where <bad2_early_ext_after> == ch_ext_split_now(1)
where <bad2_early_cookie_part> == hrr_cookie_ext_now()
where <bad2_early_ks_group> == hrr_group_now()

<bad2_early_early> ::= <et_early_data> b"\x00\x00"

<ch2psk_rec> ::= <ct_handshake> <rec_version_legacy> <ch2psk_rec_len> <ch2psk_hs>             # 5.1 a second ClientHello's record has version 0x0303 (C140)
<ch2psk_rec_len> ::= <len16>
<ch2psk_hs> ::= b"\x01" <ch2psk_hs_len> <ch2psk_body>
<ch2psk_hs_len> ::= <len24>
<ch2psk_body> ::= <ch2psk_legacy_version> <ch2psk_random> <ch2psk_session_id> <ch2psk_cipher_suites> <ch2psk_compression> <ch2psk_extensions>
<ch2psk_legacy_version> ::= b"\x03\x03"
<ch2psk_random> ::= <random32>
<ch2psk_session_id> ::= b"\x00" | b"\x20" rb'[\x00-\xff]{32}'
<ch2psk_cipher_suites> ::= rb'[\x00-\xff]+'
<ch2psk_compression> ::= b"\x01\x00"
<ch2psk_extensions> ::= <ch2psk_ext_len> <ch2psk_ext_before> <ch2psk_ext_key_share> <ch2psk_ext_after> <ch2psk_cookie_part> <ch2psk_psk>
<ch2psk_ext_len> ::= <len16>
# the first ClientHello's other extensions are repeated (4.2.2: the second ClientHello keeps them, only key_share, cookie, early_data and pre_shared_key may change): a repetition of
# extension items (type, length, data; never key_share or cookie, which have their own parts here); the values come from the first ClientHello (where equalities below)
<ch2psk_ext_before> ::= <ch2psk_ext_item>*
<ch2psk_ext_after> ::= <ch2psk_ext_item>*
<ch2psk_ext_item> ::= <ch2psk_ext_item_type> <ext_data>      # 16-octet chunks + remainder: fewer nodes to parse for the equalities below (measured on GnuTLS, <ch2psk_rec>: per-octet repetition 0.8 s, one regex terminal for the data 3.0 s, chunks 0.4 s; the cookie of wolfSSL adds about 2 s)
<ch2psk_ext_item_type> ::= rb'(\x00[\x00-\x28\x2b\x2d-\x32\x34-\xff]|[\x01-\xff][\x00-\xff])'      # not pre_shared_key (0x29), early_data (0x2a), cookie (0x2c), key_share (0x33): parts of their own
<ch2psk_cookie_part> ::= <ext_cookie_hrr>*      # 4.3.2 the cookie extension of the HelloRetryRequest (<ext_cookie_hrr>, the rule the received cookie uses), copied by the equality below; a repetition: absent when the HelloRetryRequest had none
# TODO: RFC 9846 4.2.2 / 4.3.2 a HelloRetryRequest WITH a cookie is never provoked in the live sessions (nearest nonterminal <ch2psk_cookie_part>): wolfSSL has it with its option -J, but with -J every handshake starts with an HRR and in turn 5 all three verify runs (wolfSSL with -J in a quarter of its starts, as the harness runs them) ended after 100-210 s
# with 'campaign ends: StepException: Cannot find DerivationTree(<ch2psk_rec> ... in parent.children' (Fandango 1.3.2: the equality fix of <ch2psk_cookie_part> against a cookie that changes from session to session
# leaves stale trees; reason 1: the form that derives the echo needs the equality, a dedicated cookie item without inner where, a single terminal for the cookie and 16-octet chunks were measured too: the dev runs with them crashed or were slower). wolfSSL runs without -J.

<ch2psk_ext_key_share> ::= <et_key_share> <ext_len> <ch2psk_ks_list_len> <ch2psk_ks_group> <ch2psk_ks_key_len> <ch2psk_ks_key>
<ch2psk_ks_list_len> ::= <len16>
<ch2psk_ks_group> ::= rb'[\x00-\xff]{2}'
<ch2psk_ks_key_len> ::= <len16>
<ch2psk_ks_key> ::= rb'[\x00-\xff]+' := gen_hrr_keyshare()
where <ch2psk_rec_len> == uint16(tlen(<ch2psk_hs>))
where <ch2psk_hs_len> == uint24(tlen(<ch2psk_body>))
where <ch2psk_ext_len> == uint16(tlen(<ch2psk_extensions>) - 2)
where forall <e> in <ch2psk_ext_key_share>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ch2psk_ks_list_len> == uint16(tlen(<ch2psk_ext_key_share>) - 6)
where <ch2psk_ks_key_len> == uint16(tlen(<ch2psk_ks_key>))
where <ch2psk_random> == ch_random_bytes()
where <ch2psk_session_id> == ch_sid_field()
where <ch2psk_cipher_suites> == ch_suites_field()
where <ch2psk_ext_before> == ch_ext_split_now(0)
where <ch2psk_ext_after> == ch_ext_split_now(1)
where <ch2psk_cookie_part> == hrr_cookie_ext_now()
where <ch2psk_ks_group> == hrr_group_now()

<ch2psk_psk> ::= <et_pre_shared_key> <ext_len> <ch2psk_ids_len> <ch2psk_id_len> <ch2psk_identity> <ch2psk_age> <ch2psk_binders_len> <ch2psk_binder_len> <ch2psk_binder>
<ch2psk_ids_len> ::= <len16>
<ch2psk_id_len> ::= <len16>
<ch2psk_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<ch2psk_age> ::= b"\x00\x00\x00\x00"
<ch2psk_binders_len> ::= <len16>
<ch2psk_binder_len> ::= <len8>
<ch2psk_binder> ::= rb'[\x00-\xff]{32}'
where <ch2psk_ids_len> == uint16(2 + tlen(<ch2psk_identity>) + 4)
where <ch2psk_id_len> == uint16(tlen(<ch2psk_identity>))
where <ch2psk_binders_len> == uint16(1 + tlen(<ch2psk_binder>))
where <ch2psk_binder_len> == uint8(tlen(<ch2psk_binder>))
where forall <e> in <ch2psk_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <ch2psk_binder> == xpsk_binder_for_ch2(<ch2psk_hs>)




# ===================== ClientHello offering a ticket of an earlier session as PSK (4.2.11, 4.2.9; the server must refuse, not abort) =====================
# pre_shared_key MUST be the last extension; psk_key_exchange_modes MUST accompany it. One request type per kind of value:
# the ticket of an earlier session (the server was restarted: it no longer knows it, so it ignores the PSK and runs the full handshake).
<psk_ch_rec> ::= <ct_handshake> <ch_rec_version> <psk_ch_rec_len> <psk_ch_hs>
<psk_ch_rec_len> ::= <len16>
<psk_ch_hs> ::= b"\x01" <psk_ch_hs_len> <psk_ch_body>
<psk_ch_hs_len> ::= <len24>
<psk_ch_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <psk_ch_extensions>
<psk_ch_extensions> ::= <psk_ch_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <psk_groups_and_shares> <ch_ext_psk_kex_modes> <ch_ext_pre_shared_key>
<psk_ch_ext_len> ::= <len16>
<psk_groups_and_shares> ::= <grp_x25519_secp256r1_both_shares>        # both shares: the server needs no HelloRetryRequest (the binder would break)
<ch_ext_pre_shared_key> ::= <et_pre_shared_key> <ext_len> <psk_ids_len> <psk_identity_len> <psk_identity> <psk_obfuscated_age> <psk_binders_len> <psk_binder_len> <psk_binder>
<psk_ids_len> ::= <len16>
<psk_identity_len> ::= <len16>
<psk_identity> ::= rb'[\x00-\xff]+' := pick_ticket_identity()
<psk_obfuscated_age> ::= rb'[\x00-\xff]{4}'
<psk_binders_len> ::= <len16>
<psk_binder_len> ::= <len8>
<psk_binder> ::= rb'[\x00-\xff]{32}' | rb'[\x00-\xff]{48}'
where <psk_ch_rec_len> == uint16(tlen(<psk_ch_hs>))
where <psk_ch_hs_len> == uint24(tlen(<psk_ch_body>))
where <psk_ch_ext_len> == uint16(tlen(<psk_ch_extensions>) - 2)
where <psk_ids_len> == uint16(2 + tlen(<psk_identity>) + 4)
where <psk_identity_len> == uint16(tlen(<psk_identity>))
where <psk_binders_len> == uint16(1 + tlen(<psk_binder>))
where <psk_binder_len> == uint8(tlen(<psk_binder>))
where <psk_obfuscated_age> == psk_obfuscated_age(<psk_identity>)
where <psk_binder> == psk_binder_for(<psk_ch_hs>, <psk_identity>)
where forall <e> in <ch_ext_pre_shared_key>: <e>.<ext_len> == uint16(tlen(<e>) - 4)

# ===================== requests that break a mandatory requirement on the ClientHello (each its own nonterminal) =====================
# 4.2.2: legacy_version MUST be 0x0303; "A server which receives a legacy_version value not equal to 0x0303 MUST abort the handshake with a protocol_version alert"
<bad_legacy_version> ::= b"\x03\x02" | b"\x03\x01" | b"\x03\x00"
<bad_legacy_version_rec> ::= <ct_handshake> <ch_rec_version> <bad_legacy_version_rec_len> <bad_legacy_version_hs>
<bad_legacy_version_rec_len> ::= <len16>
<bad_legacy_version_hs> ::= b"\x01" <bad_legacy_version_hs_len> <bad_legacy_version_body>
<bad_legacy_version_hs_len> ::= <len24>
<bad_legacy_version_body> ::= <bad_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_legacy_version_extensions>
<bad_legacy_version_extensions> ::= <bad_legacy_version_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_groups_and_shares>
<bad_legacy_version_ext_len> ::= <len16>
where <bad_legacy_version_rec_len> == uint16(tlen(<bad_legacy_version_hs>))
where <bad_legacy_version_hs_len> == uint24(tlen(<bad_legacy_version_body>))
where <bad_legacy_version_ext_len> == uint16(tlen(<bad_legacy_version_extensions>) - 2)
# 4.2.2: legacy_compression_methods MUST be exactly one byte, zero; "the server MUST abort the handshake with an illegal_parameter alert"
<bad_compression> ::= b"\x01\x01" | b"\x02\x00\x01" | b"\x01\xff"
<bad_compression_rec> ::= <ct_handshake> <ch_rec_version> <bad_compression_rec_len> <bad_compression_hs>
<bad_compression_rec_len> ::= <len16>
<bad_compression_hs> ::= b"\x01" <bad_compression_hs_len> <bad_compression_body>
<bad_compression_hs_len> ::= <len24>
<bad_compression_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <bad_compression> <bad_compression_extensions>
<bad_compression_extensions> ::= <bad_compression_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_groups_and_shares>
<bad_compression_ext_len> ::= <len16>
where <bad_compression_rec_len> == uint16(tlen(<bad_compression_hs>))
where <bad_compression_hs_len> == uint24(tlen(<bad_compression_body>))
where <bad_compression_ext_len> == uint16(tlen(<bad_compression_extensions>) - 2)
# 9.2: a ClientHello without pre_shared_key MUST contain signature_algorithms and supported_groups; otherwise missing_extension (4.2.3: certificate authentication)
<bad_no_signature_algorithms_rec> ::= <ct_handshake> <ch_rec_version> <bad_no_signature_algorithms_rec_len> <bad_no_signature_algorithms_hs>
<bad_no_signature_algorithms_rec_len> ::= <len16>
<bad_no_signature_algorithms_hs> ::= b"\x01" <bad_no_signature_algorithms_hs_len> <bad_no_signature_algorithms_body>
<bad_no_signature_algorithms_hs_len> ::= <len24>
<bad_no_signature_algorithms_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_no_signature_algorithms_extensions>
<bad_no_signature_algorithms_extensions> ::= <bad_no_signature_algorithms_ext_len> <ch_ext_supported_versions> <ch_groups_and_shares>
<bad_no_signature_algorithms_ext_len> ::= <len16>
where <bad_no_signature_algorithms_rec_len> == uint16(tlen(<bad_no_signature_algorithms_hs>))
where <bad_no_signature_algorithms_hs_len> == uint24(tlen(<bad_no_signature_algorithms_body>))
where <bad_no_signature_algorithms_ext_len> == uint16(tlen(<bad_no_signature_algorithms_extensions>) - 2)
# 9.2: supported_groups requires key_share ("and vice versa"); otherwise missing_extension
<bad_groups_without_key_share_rec> ::= <ct_handshake> <ch_rec_version> <bad_groups_without_key_share_rec_len> <bad_groups_without_key_share_hs>
<bad_groups_without_key_share_rec_len> ::= <len16>
<bad_groups_without_key_share_hs> ::= b"\x01" <bad_groups_without_key_share_hs_len> <bad_groups_without_key_share_body>
<bad_groups_without_key_share_hs_len> ::= <len24>
<bad_groups_without_key_share_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_groups_without_key_share_extensions>
<bad_groups_without_key_share_extensions> ::= <bad_groups_without_key_share_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519>
<bad_groups_without_key_share_ext_len> ::= <len16>
where <bad_groups_without_key_share_rec_len> == uint16(tlen(<bad_groups_without_key_share_hs>))
where <bad_groups_without_key_share_hs_len> == uint24(tlen(<bad_groups_without_key_share_body>))
where <bad_groups_without_key_share_ext_len> == uint16(tlen(<bad_groups_without_key_share_extensions>) - 2)
<bad_key_share_without_groups_rec> ::= <ct_handshake> <ch_rec_version> <bad_key_share_without_groups_rec_len> <bad_key_share_without_groups_hs>
<bad_key_share_without_groups_rec_len> ::= <len16>
<bad_key_share_without_groups_hs> ::= b"\x01" <bad_key_share_without_groups_hs_len> <bad_key_share_without_groups_body>
<bad_key_share_without_groups_hs_len> ::= <len24>
<bad_key_share_without_groups_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_key_share_without_groups_extensions>
<bad_key_share_without_groups_extensions> ::= <bad_key_share_without_groups_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_key_share_x25519>
<bad_key_share_without_groups_ext_len> ::= <len16>
where <bad_key_share_without_groups_rec_len> == uint16(tlen(<bad_key_share_without_groups_hs>))
where <bad_key_share_without_groups_hs_len> == uint24(tlen(<bad_key_share_without_groups_body>))
where <bad_key_share_without_groups_ext_len> == uint16(tlen(<bad_key_share_without_groups_extensions>) - 2)
# 5 / D.4: a change_cipher_spec record whose single byte is not 0x01
<bad_ccs_rec> ::= <ct_change_cipher_spec> <rec_version_legacy> b"\x00\x01" <bad_ccs_value>
<bad_ccs_value> ::= b"\x00" | b"\x02" | b"\xff"


# ===================== external PSK (RFC 9846 2.2, 4.3.9, 4.3.11): configured identity and key, provisioned in every server =====================
# request of the first kind: only the configured identity with its binder; it accepts a ServerHello that selects the PSK, one that ignores it (full handshake) and any alert
<xpsk_rec> ::= <ct_handshake> <ch_rec_version> <xpsk_rec_len> <xpsk_hs>
<xpsk_rec_len> ::= <len16>
<xpsk_hs> ::= b"\x01" <xpsk_hs_len> <xpsk_body>
<xpsk_hs_len> ::= <len24>
<xpsk_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <xpsk_extensions>
<xpsk_extensions> ::= <xpsk_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpsk_kex> <xpsk_psk>
<xpsk_ext_len> ::= <len16>
<xpsk_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpsk_psk> ::= <et_pre_shared_key> <ext_len> <xpsk_ids_len> <xpsk_id_len> <xpsk_identity> <xpsk_age> <xpsk_binders_len> <xpsk_binder_len> <xpsk_binder>
<xpsk_ids_len> ::= <len16>
<xpsk_id_len> ::= <len16>
<xpsk_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpsk_age> ::= b"\x00\x00\x00\x00"
<xpsk_binders_len> ::= <len16>
<xpsk_binder_len> ::= <len8>
<xpsk_binder> ::= rb'[\x00-\xff]{32}'
where <xpsk_rec_len> == uint16(tlen(<xpsk_hs>))
where <xpsk_hs_len> == uint24(tlen(<xpsk_body>))
where <xpsk_ext_len> == uint16(tlen(<xpsk_extensions>) - 2)
where <xpsk_ids_len> == uint16(2 + tlen(<xpsk_identity>) + 4)
where <xpsk_id_len> == uint16(tlen(<xpsk_identity>))
where <xpsk_binders_len> == uint16(1 + tlen(<xpsk_binder>))
where <xpsk_binder_len> == uint8(tlen(<xpsk_binder>))
where forall <e> in <xpsk_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpsk_binder> == xpsk_binder_for(<xpsk_hs>)
# requests of the second kind (each only wrong values): an identity the server does not know; a binder that does not verify
# 4.3.10 / 2.3: the configured PSK with early_data: 0-RTT application data protected under client_early_traffic_secret follows the ClientHello
<xpske_rec> ::= <ct_handshake> <ch_rec_version> <xpske_rec_len> <xpske_hs>
<xpske_rec_len> ::= <len16>
<xpske_hs> ::= b"\x01" <xpske_hs_len> <xpske_body>
<xpske_hs_len> ::= <len24>
<xpske_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <xpske_extensions>
<xpske_extensions> ::= <xpske_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpske_kex> <ch_ext_early_data> <xpske_psk>
<xpske_ext_len> ::= <len16>
<xpske_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpske_psk> ::= <et_pre_shared_key> <ext_len> <xpske_ids_len> <xpske_id_len> <xpske_identity> <xpske_age> <xpske_binders_len> <xpske_binder_len> <xpske_binder>
<xpske_ids_len> ::= <len16>
<xpske_id_len> ::= <len16>
<xpske_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpske_age> ::= b"\x00\x00\x00\x00"
<xpske_binders_len> ::= <len16>
<xpske_binder_len> ::= <len8>
<xpske_binder> ::= rb'[\x00-\xff]{32}'
where <xpske_rec_len> == uint16(tlen(<xpske_hs>))
where <xpske_hs_len> == uint24(tlen(<xpske_body>))
where <xpske_ext_len> == uint16(tlen(<xpske_extensions>) - 2)
where <xpske_ids_len> == uint16(2 + tlen(<xpske_identity>) + 4)
where <xpske_id_len> == uint16(tlen(<xpske_identity>))
where <xpske_binders_len> == uint16(1 + tlen(<xpske_binder>))
where <xpske_binder_len> == uint8(tlen(<xpske_binder>))
where forall <e> in <xpske_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpske_binder> == xpsk_binder_for(<xpske_hs>)
<xpskec_rec> ::= <ct_handshake> <ch_rec_version> <xpskec_rec_len> <xpskec_hs> <xpskec_ccs>
<xpskec_rec_len> ::= <len16>
<xpskec_hs> ::= b"\x01" <xpskec_hs_len> <xpskec_body>
<xpskec_hs_len> ::= <len24>
<xpskec_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <xpskec_extensions>
<xpskec_extensions> ::= <xpskec_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskec_kex> <ch_ext_early_data> <xpskec_psk>
<xpskec_ext_len> ::= <len16>
<xpskec_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpskec_ccs> ::= b"\x14\x03\x03\x00\x01\x01"      # RFC 9846 D.4 / 5: the dummy change_cipher_spec record right after the first ClientHello when early data is offered (a second record of the same message)
<xpskec_psk> ::= <et_pre_shared_key> <ext_len> <xpskec_ids_len> <xpskec_id_len> <xpskec_identity> <xpskec_age> <xpskec_binders_len> <xpskec_binder_len> <xpskec_binder>
<xpskec_ids_len> ::= <len16>
<xpskec_id_len> ::= <len16>
<xpskec_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpskec_age> ::= b"\x00\x00\x00\x00"
<xpskec_binders_len> ::= <len16>
<xpskec_binder_len> ::= <len8>
<xpskec_binder> ::= rb'[\x00-\xff]{32}'
where <xpskec_rec_len> == uint16(tlen(<xpskec_hs>))
where <xpskec_hs_len> == uint24(tlen(<xpskec_body>))
where <xpskec_ext_len> == uint16(tlen(<xpskec_extensions>) - 2)
where <xpskec_ids_len> == uint16(2 + tlen(<xpskec_identity>) + 4)
where <xpskec_id_len> == uint16(tlen(<xpskec_identity>))
where <xpskec_binders_len> == uint16(1 + tlen(<xpskec_binder>))
where <xpskec_binder_len> == uint8(tlen(<xpskec_binder>))
where forall <e> in <xpskec_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpskec_binder> == xpsk_binder_for(<xpskec_hs>)
# 2.3 / 4.2.10 / D.4: the ClientHello with early_data AND the first 0-RTT record in the same message (with / without the dummy change_cipher_spec between them); the server accepts, ignores or retries (HelloRetryRequest) with those records really sent
<xpskea_rec> ::= <ct_handshake> <ch_rec_version> <xpskea_rec_len> <xpskea_hs> <xpskea_ea>
<xpskea_rec_len> ::= <len16>
<xpskea_hs> ::= b"\x01" <xpskea_hs_len> <xpskea_body>
<xpskea_hs_len> ::= <len24>
<xpskea_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <xpskea_extensions>
<xpskea_extensions> ::= <xpskea_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskea_kex> <ch_ext_early_data> <xpskea_psk>
<xpskea_ext_len> ::= <len16>
<xpskea_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpskea_ea> ::= b"\x17\x03\x03" <xpskea_ea_len> <xpskea_ea_body>      # 2.3 / 4.2.10: the first 0-RTT record right behind the ClientHello, in the same message (before the server's reply is read)
<xpskea_ea_len> ::= <len16>
<xpskea_ea_body> ::= rb'[\x00-\xff]+'
where <xpskea_ea_len> == uint16(tlen(<xpskea_ea_body>))
where <xpskea_ea_body> == early_app_for(<xpskea_hs>)
<xpskea_psk> ::= <et_pre_shared_key> <ext_len> <xpskea_ids_len> <xpskea_id_len> <xpskea_identity> <xpskea_age> <xpskea_binders_len> <xpskea_binder_len> <xpskea_binder>
<xpskea_ids_len> ::= <len16>
<xpskea_id_len> ::= <len16>
<xpskea_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpskea_age> ::= b"\x00\x00\x00\x00"
<xpskea_binders_len> ::= <len16>
<xpskea_binder_len> ::= <len8>
<xpskea_binder> ::= rb'[\x00-\xff]{32}'
where <xpskea_rec_len> == uint16(tlen(<xpskea_hs>))
where <xpskea_hs_len> == uint24(tlen(<xpskea_body>))
where <xpskea_ext_len> == uint16(tlen(<xpskea_extensions>) - 2)
where <xpskea_ids_len> == uint16(2 + tlen(<xpskea_identity>) + 4)
where <xpskea_id_len> == uint16(tlen(<xpskea_identity>))
where <xpskea_binders_len> == uint16(1 + tlen(<xpskea_binder>))
where <xpskea_binder_len> == uint8(tlen(<xpskea_binder>))
where forall <e> in <xpskea_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpskea_binder> == xpsk_binder_for(<xpskea_hs>)
<xpskeac_rec> ::= <ct_handshake> <ch_rec_version> <xpskeac_rec_len> <xpskeac_hs> <xpskeac_ccs> <xpskeac_ea>
<xpskeac_rec_len> ::= <len16>
<xpskeac_hs> ::= b"\x01" <xpskeac_hs_len> <xpskeac_body>
<xpskeac_hs_len> ::= <len24>
<xpskeac_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <xpskeac_extensions>
<xpskeac_extensions> ::= <xpskeac_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskeac_kex> <ch_ext_early_data> <xpskeac_psk>
<xpskeac_ext_len> ::= <len16>
<xpskeac_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpskeac_ea> ::= b"\x17\x03\x03" <xpskeac_ea_len> <xpskeac_ea_body>      # 2.3 / 4.2.10: the first 0-RTT record right behind the ClientHello, in the same message (before the server's reply is read)
<xpskeac_ea_len> ::= <len16>
<xpskeac_ea_body> ::= rb'[\x00-\xff]+'
where <xpskeac_ea_len> == uint16(tlen(<xpskeac_ea_body>))
where <xpskeac_ea_body> == early_app_for(<xpskeac_hs>)
<xpskeac_ccs> ::= b"\x14\x03\x03\x00\x01\x01"      # RFC 9846 D.4 / 5: the dummy change_cipher_spec record right after the first ClientHello when early data is offered (a second record of the same message)
<xpskeac_psk> ::= <et_pre_shared_key> <ext_len> <xpskeac_ids_len> <xpskeac_id_len> <xpskeac_identity> <xpskeac_age> <xpskeac_binders_len> <xpskeac_binder_len> <xpskeac_binder>
<xpskeac_ids_len> ::= <len16>
<xpskeac_id_len> ::= <len16>
<xpskeac_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpskeac_age> ::= b"\x00\x00\x00\x00"
<xpskeac_binders_len> ::= <len16>
<xpskeac_binder_len> ::= <len8>
<xpskeac_binder> ::= rb'[\x00-\xff]{32}'
where <xpskeac_rec_len> == uint16(tlen(<xpskeac_hs>))
where <xpskeac_hs_len> == uint24(tlen(<xpskeac_body>))
where <xpskeac_ext_len> == uint16(tlen(<xpskeac_extensions>) - 2)
where <xpskeac_ids_len> == uint16(2 + tlen(<xpskeac_identity>) + 4)
where <xpskeac_id_len> == uint16(tlen(<xpskeac_identity>))
where <xpskeac_binders_len> == uint16(1 + tlen(<xpskeac_binder>))
where <xpskeac_binder_len> == uint8(tlen(<xpskeac_binder>))
where forall <e> in <xpskeac_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpskeac_binder> == xpsk_binder_for(<xpskeac_hs>)
<xpskeb_rec> ::= <ct_handshake> <ch_rec_version> <xpskeb_rec_len> <xpskeb_hs> <xpskeb_ccs> <xpskeb_ea>
<xpskeb_rec_len> ::= <len16>
<xpskeb_hs> ::= b"\x01" <xpskeb_hs_len> <xpskeb_body>
<xpskeb_hs_len> ::= <len24>
<xpskeb_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <xpskeb_extensions>
<xpskeb_extensions> ::= <xpskeb_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskeb_kex> <ch_ext_early_data> <xpskeb_psk>
<xpskeb_ext_len> ::= <len16>
<xpskeb_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<xpskeb_ea> ::= b"\x17\x03\x03" <xpskeb_ea_len> <xpskeb_ea_body>      # 2.3 / 4.2.10: the first 0-RTT record right behind the ClientHello, in the same message (before the server's reply is read)
<xpskeb_ea_len> ::= <len16>
<xpskeb_ea_body> ::= rb'[\x00-\xff]+'
where <xpskeb_ea_len> == uint16(tlen(<xpskeb_ea_body>))
where <xpskeb_ea_body> == early_app_for(<xpskeb_hs>)
<xpskeb_eb> ::= b"\x17\x03\x03" <xpskeb_eb_len> <xpskeb_eb_body>      # the second 0-RTT record (sequence number 1)
<xpskeb_eb_len> ::= <len16>
<xpskeb_eb_body> ::= rb'[\x00-\xff]+'
where <xpskeb_eb_len> == uint16(tlen(<xpskeb_eb_body>))
where <xpskeb_eb_body> == early_app_for(<xpskeb_hs>, 1)
<xpskeb_ccs> ::= b"\x14\x03\x03\x00\x01\x01"      # RFC 9846 D.4 / 5: the dummy change_cipher_spec record right after the first ClientHello when early data is offered (a second record of the same message)
<xpskeb_psk> ::= <et_pre_shared_key> <ext_len> <xpskeb_ids_len> <xpskeb_id_len> <xpskeb_identity> <xpskeb_age> <xpskeb_binders_len> <xpskeb_binder_len> <xpskeb_binder>
<xpskeb_ids_len> ::= <len16>
<xpskeb_id_len> ::= <len16>
<xpskeb_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpskeb_age> ::= b"\x00\x00\x00\x00"
<xpskeb_binders_len> ::= <len16>
<xpskeb_binder_len> ::= <len8>
<xpskeb_binder> ::= rb'[\x00-\xff]{32}'
where <xpskeb_rec_len> == uint16(tlen(<xpskeb_hs>))
where <xpskeb_hs_len> == uint24(tlen(<xpskeb_body>))
where <xpskeb_ext_len> == uint16(tlen(<xpskeb_extensions>) - 2)
where <xpskeb_ids_len> == uint16(2 + tlen(<xpskeb_identity>) + 4)
where <xpskeb_id_len> == uint16(tlen(<xpskeb_identity>))
where <xpskeb_binders_len> == uint16(1 + tlen(<xpskeb_binder>))
where <xpskeb_binder_len> == uint8(tlen(<xpskeb_binder>))
where forall <e> in <xpskeb_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpskeb_binder> == xpsk_binder_for(<xpskeb_hs>)
<xpskid_rec> ::= <ct_handshake> <ch_rec_version> <xpskid_rec_len> <xpskid_hs>
<xpskid_rec_len> ::= <len16>
<xpskid_hs> ::= b"\x01" <xpskid_hs_len> <xpskid_body>
<xpskid_hs_len> ::= <len24>
<xpskid_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <xpskid_extensions>
<xpskid_extensions> ::= <xpskid_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskid_kex> <xpskid_psk>
<xpskid_ext_len> ::= <len16>
<xpskid_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe>
<xpskid_psk> ::= <et_pre_shared_key> <ext_len> <xpskid_ids_len> <xpskid_id_len> <xpskid_identity> <xpskid_age> <xpskid_binders_len> <xpskid_binder_len> <xpskid_binder>
<xpskid_ids_len> ::= <len16>
<xpskid_id_len> ::= <len16>
<xpskid_identity> ::= rb'[\x00-\xff]+' := wrong_psk_identity()
<xpskid_age> ::= b"\x00\x00\x00\x00"
<xpskid_binders_len> ::= <len16>
<xpskid_binder_len> ::= <len8>
<xpskid_binder> ::= rb'[\x00-\xff]{32}'
where <xpskid_rec_len> == uint16(tlen(<xpskid_hs>))
where <xpskid_hs_len> == uint24(tlen(<xpskid_body>))
where <xpskid_ext_len> == uint16(tlen(<xpskid_extensions>) - 2)
where <xpskid_ids_len> == uint16(2 + tlen(<xpskid_identity>) + 4)
where <xpskid_id_len> == uint16(tlen(<xpskid_identity>))
where <xpskid_binders_len> == uint16(1 + tlen(<xpskid_binder>))
where <xpskid_binder_len> == uint8(tlen(<xpskid_binder>))
where forall <e> in <xpskid_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <xpskid_binder> == xpsk_binder_for(<xpskid_hs>)
<xpskbd_rec> ::= <ct_handshake> <ch_rec_version> <xpskbd_rec_len> <xpskbd_hs>
<xpskbd_rec_len> ::= <len16>
<xpskbd_hs> ::= b"\x01" <xpskbd_hs_len> <xpskbd_body>
<xpskbd_hs_len> ::= <len24>
<xpskbd_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <xpskbd_extensions>
<xpskbd_extensions> ::= <xpskbd_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <xpskbd_kex> <xpskbd_psk>
<xpskbd_ext_len> ::= <len16>
<xpskbd_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe>
<xpskbd_psk> ::= <et_pre_shared_key> <ext_len> <xpskbd_ids_len> <xpskbd_id_len> <xpskbd_identity> <xpskbd_age> <xpskbd_binders_len> <xpskbd_binder_len> <xpskbd_binder>
<xpskbd_ids_len> ::= <len16>
<xpskbd_id_len> ::= <len16>
<xpskbd_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<xpskbd_age> ::= b"\x00\x00\x00\x00"
<xpskbd_binders_len> ::= <len16>
<xpskbd_binder_len> ::= <len8>
<xpskbd_binder> ::= rb'[\x00-\xff]{32}'
where <xpskbd_rec_len> == uint16(tlen(<xpskbd_hs>))
where <xpskbd_hs_len> == uint24(tlen(<xpskbd_body>))
where <xpskbd_ext_len> == uint16(tlen(<xpskbd_extensions>) - 2)
where <xpskbd_ids_len> == uint16(2 + tlen(<xpskbd_identity>) + 4)
where <xpskbd_id_len> == uint16(tlen(<xpskbd_identity>))
where <xpskbd_binders_len> == uint16(1 + tlen(<xpskbd_binder>))
where <xpskbd_binder_len> == uint8(tlen(<xpskbd_binder>))
where forall <e> in <xpskbd_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
# requests that break a mandatory requirement on the ClientHello (each its own nonterminal)
# 4.3.9: a ClientHello with pre_shared_key and without psk_key_exchange_modes: the server MUST abort the handshake
<bad_xpsk_nomodes_rec> ::= <ct_handshake> <ch_rec_version> <bad_xpsk_nomodes_rec_len> <bad_xpsk_nomodes_hs>
<bad_xpsk_nomodes_rec_len> ::= <len16>
<bad_xpsk_nomodes_hs> ::= b"\x01" <bad_xpsk_nomodes_hs_len> <bad_xpsk_nomodes_body>
<bad_xpsk_nomodes_hs_len> ::= <len24>
<bad_xpsk_nomodes_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_xpsk_nomodes_extensions>
<bad_xpsk_nomodes_extensions> ::= <bad_xpsk_nomodes_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <bad_xpsk_nomodes_psk>
<bad_xpsk_nomodes_ext_len> ::= <len16>
<bad_xpsk_nomodes_psk> ::= <et_pre_shared_key> <ext_len> <bad_xpsk_nomodes_ids_len> <bad_xpsk_nomodes_id_len> <bad_xpsk_nomodes_identity> <bad_xpsk_nomodes_age> <bad_xpsk_nomodes_binders_len> <bad_xpsk_nomodes_binder_len> <bad_xpsk_nomodes_binder>
<bad_xpsk_nomodes_ids_len> ::= <len16>
<bad_xpsk_nomodes_id_len> ::= <len16>
<bad_xpsk_nomodes_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<bad_xpsk_nomodes_age> ::= b"\x00\x00\x00\x00"
<bad_xpsk_nomodes_binders_len> ::= <len16>
<bad_xpsk_nomodes_binder_len> ::= <len8>
<bad_xpsk_nomodes_binder> ::= rb'[\x00-\xff]{32}'
where <bad_xpsk_nomodes_rec_len> == uint16(tlen(<bad_xpsk_nomodes_hs>))
where <bad_xpsk_nomodes_hs_len> == uint24(tlen(<bad_xpsk_nomodes_body>))
where <bad_xpsk_nomodes_ext_len> == uint16(tlen(<bad_xpsk_nomodes_extensions>) - 2)
where <bad_xpsk_nomodes_ids_len> == uint16(2 + tlen(<bad_xpsk_nomodes_identity>) + 4)
where <bad_xpsk_nomodes_id_len> == uint16(tlen(<bad_xpsk_nomodes_identity>))
where <bad_xpsk_nomodes_binders_len> == uint16(1 + tlen(<bad_xpsk_nomodes_binder>))
where <bad_xpsk_nomodes_binder_len> == uint8(tlen(<bad_xpsk_nomodes_binder>))
where forall <e> in <bad_xpsk_nomodes_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <bad_xpsk_nomodes_binder> == xpsk_binder_for(<bad_xpsk_nomodes_hs>)
# 4.3.11 / 4.3: pre_shared_key MUST be the last extension: the server MUST fail the handshake with illegal_parameter
<bad_xpsk_notlast_rec> ::= <ct_handshake> <ch_rec_version> <bad_xpsk_notlast_rec_len> <bad_xpsk_notlast_hs>
<bad_xpsk_notlast_rec_len> ::= <len16>
<bad_xpsk_notlast_hs> ::= b"\x01" <bad_xpsk_notlast_hs_len> <bad_xpsk_notlast_body>
<bad_xpsk_notlast_hs_len> ::= <len24>
<bad_xpsk_notlast_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_xpsk_notlast_extensions>
<bad_xpsk_notlast_extensions> ::= <bad_xpsk_notlast_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <bad_xpsk_notlast_kex> <bad_xpsk_notlast_psk> <ch_ext_extended_master_secret>
<bad_xpsk_notlast_ext_len> ::= <len16>
<bad_xpsk_notlast_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe>
<bad_xpsk_notlast_psk> ::= <et_pre_shared_key> <ext_len> <bad_xpsk_notlast_ids_len> <bad_xpsk_notlast_id_len> <bad_xpsk_notlast_identity> <bad_xpsk_notlast_age> <bad_xpsk_notlast_binders_len> <bad_xpsk_notlast_binder_len> <bad_xpsk_notlast_binder>
<bad_xpsk_notlast_ids_len> ::= <len16>
<bad_xpsk_notlast_id_len> ::= <len16>
<bad_xpsk_notlast_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<bad_xpsk_notlast_age> ::= b"\x00\x00\x00\x00"
<bad_xpsk_notlast_binders_len> ::= <len16>
<bad_xpsk_notlast_binder_len> ::= <len8>
<bad_xpsk_notlast_binder> ::= rb'[\x00-\xff]{32}'
where <bad_xpsk_notlast_rec_len> == uint16(tlen(<bad_xpsk_notlast_hs>))
where <bad_xpsk_notlast_hs_len> == uint24(tlen(<bad_xpsk_notlast_body>))
where <bad_xpsk_notlast_ext_len> == uint16(tlen(<bad_xpsk_notlast_extensions>) - 2)
where <bad_xpsk_notlast_ids_len> == uint16(2 + tlen(<bad_xpsk_notlast_identity>) + 4)
where <bad_xpsk_notlast_id_len> == uint16(tlen(<bad_xpsk_notlast_identity>))
where <bad_xpsk_notlast_binders_len> == uint16(1 + tlen(<bad_xpsk_notlast_binder>))
where <bad_xpsk_notlast_binder_len> == uint8(tlen(<bad_xpsk_notlast_binder>))
where forall <e> in <bad_xpsk_notlast_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
# 4.3.10 (C67): early_data with two identities, the configured PSK second: the PSK used for early data MUST be the first, so the server must not accept early_data (the 0-RTT data is never sent)
<bad_xpske_second_rec> ::= <ct_handshake> <ch_rec_version> <bad_xpske_second_rec_len> <bad_xpske_second_hs>
<bad_xpske_second_rec_len> ::= <len16>
<bad_xpske_second_hs> ::= b"\x01" <bad_xpske_second_hs_len> <bad_xpske_second_body>
<bad_xpske_second_hs_len> ::= <len24>
<bad_xpske_second_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <bad_xpske_second_extensions>
<bad_xpske_second_extensions> ::= <bad_xpske_second_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <bad_xpske_second_kex> <ch_ext_early_data> <bad_xpske_second_psk>
<bad_xpske_second_ext_len> ::= <len16>
<bad_xpske_second_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<bad_xpske_second_ids_len> ::= <len16>
<bad_xpske_second_id_len> ::= <len16>
<bad_xpske_second_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<bad_xpske_second_age> ::= b"\x00\x00\x00\x00"
<bad_xpske_second_binders_len> ::= <len16>
<bad_xpske_second_binder_len> ::= <len8>
<bad_xpske_second_binder> ::= rb'[\x00-\xff]{32}'
where <bad_xpske_second_rec_len> == uint16(tlen(<bad_xpske_second_hs>))
where <bad_xpske_second_hs_len> == uint24(tlen(<bad_xpske_second_body>))
where <bad_xpske_second_ext_len> == uint16(tlen(<bad_xpske_second_extensions>) - 2)
where <bad_xpske_second_id_len> == uint16(tlen(<bad_xpske_second_identity>))
where <bad_xpske_second_binder_len> == uint8(tlen(<bad_xpske_second_binder>))
where forall <e> in <bad_xpske_second_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_xpske_second_psk> ::= <et_pre_shared_key> <ext_len> <bad_xpske_second_ids_len> <bad_xpske_second_id1_len> <bad_xpske_second_identity1> <bad_xpske_second_age1> <bad_xpske_second_id_len> <bad_xpske_second_identity> <bad_xpske_second_age> <bad_xpske_second_binders_len> <bad_xpske_second_binder1_len> <bad_xpske_second_binder1> <bad_xpske_second_binder_len> <bad_xpske_second_binder>
<bad_xpske_second_identity1> ::= rb'[\x00-\xff]+' := wrong_psk_identity()
<bad_xpske_second_age1> ::= b"\x00\x00\x00\x00"
<bad_xpske_second_id1_len> ::= <len16>
<bad_xpske_second_binder1_len> ::= <len8>
<bad_xpske_second_binder1> ::= rb'[\x00-\xff]{32}'
where <bad_xpske_second_ids_len> == uint16(2 + tlen(<bad_xpske_second_identity1>) + 4 + 2 + tlen(<bad_xpske_second_identity>) + 4)
where <bad_xpske_second_id1_len> == uint16(tlen(<bad_xpske_second_identity1>))
where <bad_xpske_second_binders_len> == uint16(1 + tlen(<bad_xpske_second_binder1>) + 1 + tlen(<bad_xpske_second_binder>))
where <bad_xpske_second_binder1_len> == uint8(tlen(<bad_xpske_second_binder1>))
where <bad_xpske_second_binder> == xpsk_binder_for2(<bad_xpske_second_hs>)
<bad_xpske_first_rec> ::= <ct_handshake> <ch_rec_version> <bad_xpske_first_rec_len> <bad_xpske_first_hs>
<bad_xpske_first_rec_len> ::= <len16>
<bad_xpske_first_hs> ::= b"\x01" <bad_xpske_first_hs_len> <bad_xpske_first_body>
<bad_xpske_first_hs_len> ::= <len24>
<bad_xpske_first_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites_psk0rtt> <ch_compression> <bad_xpske_first_extensions>
<bad_xpske_first_extensions> ::= <bad_xpske_first_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <bad_xpske_first_kex> <ch_ext_early_data> <bad_xpske_first_psk>
<bad_xpske_first_ext_len> ::= <len16>
<bad_xpske_first_kex> ::= <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_dhe> | <grp_x25519_secp256r1_both_shares> <ch_ext_psk_kex_modes_both> | <ch_ext_psk_kex_modes_ke> | <grp_x25519> <ch_ext_psk_kex_modes_dhe> | <grp_hrr_empty_shares> <ch_ext_psk_kex_modes_dhe>
<bad_xpske_first_ids_len> ::= <len16>
<bad_xpske_first_id_len> ::= <len16>
<bad_xpske_first_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<bad_xpske_first_age> ::= b"\x00\x00\x00\x00"
<bad_xpske_first_binders_len> ::= <len16>
<bad_xpske_first_binder_len> ::= <len8>
<bad_xpske_first_binder> ::= rb'[\x00-\xff]{32}'
where <bad_xpske_first_rec_len> == uint16(tlen(<bad_xpske_first_hs>))
where <bad_xpske_first_hs_len> == uint24(tlen(<bad_xpske_first_body>))
where <bad_xpske_first_ext_len> == uint16(tlen(<bad_xpske_first_extensions>) - 2)
where <bad_xpske_first_id_len> == uint16(tlen(<bad_xpske_first_identity>))
where <bad_xpske_first_binder_len> == uint8(tlen(<bad_xpske_first_binder>))
where forall <e> in <bad_xpske_first_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_xpske_first_psk> ::= <et_pre_shared_key> <ext_len> <bad_xpske_first_ids_len> <bad_xpske_first_id_len> <bad_xpske_first_identity> <bad_xpske_first_age> <bad_xpske_first_id1_len> <bad_xpske_first_identity1> <bad_xpske_first_age1> <bad_xpske_first_binders_len> <bad_xpske_first_binder_len> <bad_xpske_first_binder> <bad_xpske_first_binder1_len> <bad_xpske_first_binder1>
<bad_xpske_first_identity1> ::= rb'[\x00-\xff]+' := wrong_psk_identity()
<bad_xpske_first_age1> ::= b"\x00\x00\x00\x00"
<bad_xpske_first_id1_len> ::= <len16>
<bad_xpske_first_binder1_len> ::= <len8>
<bad_xpske_first_binder1> ::= rb'[\x00-\xff]{32}'
where <bad_xpske_first_ids_len> == uint16(2 + tlen(<bad_xpske_first_identity>) + 4 + 2 + tlen(<bad_xpske_first_identity1>) + 4)
where <bad_xpske_first_id1_len> == uint16(tlen(<bad_xpske_first_identity1>))
where <bad_xpske_first_binders_len> == uint16(1 + tlen(<bad_xpske_first_binder>) + 1 + tlen(<bad_xpske_first_binder1>))
where <bad_xpske_first_binder1_len> == uint8(tlen(<bad_xpske_first_binder1>))
where <bad_xpske_first_binder> == xpsk_binder_for2(<bad_xpske_first_hs>)
# 4.3.9 (C65): psk_dhe_ke offered but no key_share (the client MUST supply key_share values): the server cannot use the PSK; every reply the spec allows (a full handshake, a HelloRetryRequest, an alert, a close)
<bad_xpsk_nokeyshare_rec> ::= <ct_handshake> <ch_rec_version> <bad_xpsk_nokeyshare_rec_len> <bad_xpsk_nokeyshare_hs>
<bad_xpsk_nokeyshare_rec_len> ::= <len16>
<bad_xpsk_nokeyshare_hs> ::= b"\x01" <bad_xpsk_nokeyshare_hs_len> <bad_xpsk_nokeyshare_body>
<bad_xpsk_nokeyshare_hs_len> ::= <len24>
<bad_xpsk_nokeyshare_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_xpsk_nokeyshare_extensions>
<bad_xpsk_nokeyshare_extensions> ::= <bad_xpsk_nokeyshare_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <bad_xpsk_nokeyshare_kex> <bad_xpsk_nokeyshare_psk>
<bad_xpsk_nokeyshare_ext_len> ::= <len16>
<bad_xpsk_nokeyshare_kex> ::= <ch_ext_supported_groups_x25519> <ch_ext_psk_kex_modes_dhe>
<bad_xpsk_nokeyshare_psk> ::= <et_pre_shared_key> <ext_len> <bad_xpsk_nokeyshare_ids_len> <bad_xpsk_nokeyshare_id_len> <bad_xpsk_nokeyshare_identity> <bad_xpsk_nokeyshare_age> <bad_xpsk_nokeyshare_binders_len> <bad_xpsk_nokeyshare_binder_len> <bad_xpsk_nokeyshare_binder>
<bad_xpsk_nokeyshare_ids_len> ::= <len16>
<bad_xpsk_nokeyshare_id_len> ::= <len16>
<bad_xpsk_nokeyshare_identity> ::= rb'[\x00-\xff]+' := PSK_IDENTITY.encode()
<bad_xpsk_nokeyshare_age> ::= b"\x00\x00\x00\x00"
<bad_xpsk_nokeyshare_binders_len> ::= <len16>
<bad_xpsk_nokeyshare_binder_len> ::= <len8>
<bad_xpsk_nokeyshare_binder> ::= rb'[\x00-\xff]{32}'
where <bad_xpsk_nokeyshare_rec_len> == uint16(tlen(<bad_xpsk_nokeyshare_hs>))
where <bad_xpsk_nokeyshare_hs_len> == uint24(tlen(<bad_xpsk_nokeyshare_body>))
where <bad_xpsk_nokeyshare_ext_len> == uint16(tlen(<bad_xpsk_nokeyshare_extensions>) - 2)
where <bad_xpsk_nokeyshare_ids_len> == uint16(2 + tlen(<bad_xpsk_nokeyshare_identity>) + 4)
where <bad_xpsk_nokeyshare_id_len> == uint16(tlen(<bad_xpsk_nokeyshare_identity>))
where <bad_xpsk_nokeyshare_binders_len> == uint16(1 + tlen(<bad_xpsk_nokeyshare_binder>))
where <bad_xpsk_nokeyshare_binder_len> == uint8(tlen(<bad_xpsk_nokeyshare_binder>))
where forall <e> in <bad_xpsk_nokeyshare_psk>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where <bad_xpsk_nokeyshare_binder> == xpsk_binder_for(<bad_xpsk_nokeyshare_hs>)

# ===================== TODO: omissions (each names the spec section and the nearest nonterminal; reasons in REPORT.md) =====================
# TODO: RFC 9846 4.6.2 / 4.3.6 / 4.7.2 post-handshake client authentication, the USE of the extension: post_handshake_auth is offered (<ch_ext_post_handshake_auth>, in <ch_ext_more>: the negotiation), but a post-handshake
#       CertificateRequest (non-empty certificate_request_context, in a protected record after the handshake) and the client's Certificate / CertificateVerify / Finished reply over the extended transcript (4.4.3, 4.4.4) are not
#       derived; nearest nonterminal <server_initiative>. Reason (6): no tested server sends the request unprompted: each sends it only when its application asks for it after the handshake (gnutls_reauth,
#       wolfSSL_request_certificate), which the test setup (the server's command line and its network connection) cannot trigger; Mbed TLS has no such feature. A server that does send it is reported as a violation.
# (6 / 6.1: a client alert in <state_start_hrr> is <ex_close_plain>, a plaintext record because the client has no traffic key before the ServerHello; in the other server-turn handshake states <ex_close> is offered, protected under the client handshake key.)
# TODO: RFC 9846 5.1 handshake messages COALESCED in one record, and records that END one message and START the next. Derived: <co_a_rec> (EncryptedExtensions Certificate CertificateVerify Finished), <co_b_rec> (EncryptedExtensions CertificateRequest Certificate CertificateVerify Finished, to <state_client_flight_after_cr>)
#       and <co_c_rec> (EncryptedExtensions Finished, PSK). NOT derived, built as variants of the delivered grammar and measured with the real `verify.py` (300 s per server, the three servers in parallel, the printed median time from a reply to the next request, GnuTLS / Mbed TLS / wolfSSL; the delivery measured 455 / 400 / 314 ms in that run);
#       nearest nonterminals <state_wait_ee>, <state_wait_cert_cr>, <state_wait_cert_after_cr>, <state_wait_cv>, <state_wait_cv_after_cr>:
#       (A) <co_d_rec> (Certificate CertificateVerify Finished, one record for <state_wait_cert_cr> and <state_wait_cert_after_cr>): in same-batch dev runs of 420 s GnuTLS 554 ms against 426 ms (Mbed TLS 458 against 412 ms) and, with <co_b_rec>, 531 / 372 / 499 ms (GnuTLS / wolfSSL / Mbed TLS).
#       (B) the eleven further whole-message runs, each in the wait state before its first message and leading to the state after its last: <co_f_rec> EncryptedExtensions CertificateRequest; <co_g_rec> EncryptedExtensions Certificate; <co_h_rec> EncryptedExtensions Certificate CertificateVerify; <co_i_rec> EncryptedExtensions CertificateRequest Certificate;
#       <co_j_rec> EncryptedExtensions CertificateRequest Certificate CertificateVerify; <co_k_rec> CertificateRequest Certificate; <co_l_rec> CertificateRequest Certificate CertificateVerify; <co_m_rec> CertificateRequest Certificate CertificateVerify Finished; <co_n_rec> / <co_o_rec> Certificate CertificateVerify;
#       <co_p_rec> / <co_q_rec> CertificateVerify Finished. Measured WITHOUT <co_d_rec>, all eleven in the wait states (the variant parses, the ambiguity check finds nothing): 628 / 508 / 550 ms (GnuTLS / Mbed TLS / wolfSSL) against 455 / 400 / 314 ms for the delivery in the same kind of run: +173 / +108 / +236 ms, over the 500 ms limit on all three servers.
#       Every wait state carries one alternative per form, so every reply pays for every form (the forms that no server sends included), not only the sessions that use it.
#       (C) the records that END one message and START the next (ten forms: <ee_lcrw_rec>, <ee_lcertw_rec>, <cr_lcertw_rec>, <cert_lcvw_rec>, <cv_lsfinw_rec> = the end of one message and the WHOLE next one, and <X_lYf_rec> = the end of one message and the START of the next, followed by <Y_frag_rec>* <Y_last_rec>; `@CROSS` in the variant, the session labels
#       "lastwhole" / "lastfrag", one `where` per message on the whole, cross_whole_ok). Measured the same way: 471 / 343 / 330 ms, and the ambiguity check of `verify.py` REJECTS the variant: five lasting ambiguities (<ee_frag_rec>+ then <ee_last_rec> | <ee_lcrw_rec> in <state_wait_ee>, the same for <cr_frag_rec> in <state_wait_cert_cr>, <cert_frag_rec> in
#       <state_wait_cert_after_cr>, <cv_frag_rec> in <state_wait_cv> and <state_wait_cv_after_cr>). Reason (1), the rule "each message parses one way" cannot be kept together with the form: the last part of a split message is opaque octets, a record that holds the end of the message AND the whole next message is the same octets, and where the
#       message ends is known only from the length of the FIRST fragment, a value of another record (a `where` can read it, the grammar alone cannot, and the grammar alone must decide where a message ends). No form that keeps the rule exists in Fandango 1.3.2; an earlier same-batch dev measurement of the ten forms gave GnuTLS 443 against 421 ms and Mbed TLS 462 against 370 ms.
#       No tested server sends coalesced or split handshake records in these runs (F22), so every one of these forms would cost request time without an exchange that uses it; they are the grammar to add when a server does.
# TODO: RFC 9846 4.5.1 / 4.4.2.1 / RFC 5280: the client's own Certificate (<ccert_valid_msg>) carries one entry of the shared <cert_entry> (the configured certificate) with an EMPTY extensions field: no status_request / SCT entry extension of a valid form,
#       no chain; the OCSPResponse / SCT bodies stay opaque (cert_list_valid parses them); nearest nonterminal <ccert_valid_msg>. Reason (1): an entry extension must correspond to one of
#       the CertificateRequest (a status_request answers the server's empty status_request), so the message depends on a received value; a sent message can depend on one only through a where. Measured forms (Mbed TLS and wolfSSL, whose
#       CertificateRequest has no status_request): (a) a boolean where gating a separate request <ccert_status_msg> (where cr_status_flight_ok): False for every generation, Fandango 1.3.2 stops the whole campaign (StepException: Cannot find
#       DerivationTree(<ccert_status_rec>...)) after 85-132 s; (b) an equality of the entry's extension repetition (<ce_ext_status>*) to the value of a function (empty without status_request): 0.4 s to 13.5 s per request (median 4.2 s, 11 of 15 requests above 3 s,
#       Mbed TLS; the median over the run was 400 ms before); (c) the unconditional extension is a message that breaks "extensions MUST correspond" in every session whose CertificateRequest lacks status_request (all three servers by default, GnuTLS excepted).
# TODO: RFC 5280 4.1 (F122) the X.509 v3 certificate of a CertificateEntry as grammar (Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } with its extensions) at the payload position, nearest nonterminals <ce_data> (received) and <ccert_v_data> (sent). Derived today: the entry framing
#       (<ce_data_len> <ce_data> <ce_exts_len> <ce_ext_block>, the entry extensions typed per message); the certificate itself is one counted octet string (16-octet chunks and a remainder), parsed as X.509 v3 DER by where cert_list_valid (version, signatureAlgorithm, key type, Key Usage, parameters, chain) for received and by client_cert_der() for sent.
#       Reason (1), request delays measured with BUILT forms (dev runs of 420 s on GnuTLS, three variants of one grammar in parallel, same seed, median time from a reply to the next request; the request after the server's certificate flight, <cfin_rec>, is the one that pays for the parse of the certificate):
#       (a) the DER grammar at <ce_data> (<ce_data> ::= <x509_cert>: Certificate, TBSCertificate with version v1/v2/v3, serial, signature, issuer, validity, subject, SubjectPublicKeyInfo, extensions, signatureAlgorithm, signatureValue; DER lengths in the three forms, a counted content per TLV, a where per level; about 50 nonterminals) with the client's
#       Certificate entries on the shared <cert_entry> (an equality where `<ccert_valid_msg>..<ce_data> == client_cert_der()` per variant): GnuTLS median 554 ms, <cfin_rec> 491 ms; (b) the same with the AlgorithmIdentifiers as OID and parameters and the Key Usage extension as its own rule (about 70 nonterminals): 534 ms, <cfin_rec> 490 ms;
#       the grammar without them (the delivery of turn 7 with <co_b_rec>): 472 ms, <cfin_rec> 364 ms. A default verify run (300 s per server) of form (b) measured the request delays 385 / 539 / 564 ms (GnuTLS / Mbed TLS / wolfSSL) against 405 / 380 / 472 ms for the delivery of turn 7: the certificate parse adds to the request after every server flight, which is about every second request. With the client's entries alone on the
#       shared <cert_entry> (the DER grammar left out, the equality where on the chunked <ce_data>): the valid Certificate request <ccert_valid_rec> 788 ms against 651 ms with its own rule (GnuTLS), the other variants 1.0-1.9 s. The sent forms keep their own rules (<ccert_v_data> := client_cert_der(), ... ) for that reason; <ccert_wrong_msg> carries no certificate (30 03 02 01 01) and cannot use the shared rule anyway.
#       Not built: the Name attributes (RelativeDistinguishedName / AttributeTypeAndValue) and the values of the individual extensions as rules.

# TODO: TLS 1.2 and earlier (RFC 5246 and updates, left out by refs/spec/manifest.json: RFC 5246 is over_budget, reason 4): no TLS 1.2 handshake, fallback flight, downgrade sentinel (DOWNGRD), abbreviated handshake and session-ID resumption,
#       renegotiation (RFC 5746, secure and legacy), RFC 5077 ticket issuance (SessionTicket extension in the ServerHello, the TLS 1.2 NewSessionTicket), RFC 7627 extended master secret, RFC 7366 encrypt-then-MAC, RFC 6066 CertificateURL / CertificateStatus,
#       TLS 1.2 key exchanges (ServerKeyExchange / ClientKeyExchange: ECDHE_ECDSA, ECDHE_RSA, ECDH_anon, PSK, DHE_PSK, RSA_PSK, ECDHE_PSK; ECDSA_sign client authentication), the TLS 1.2 cipher suite families (AES-GCM / CBC / CCM, ChaCha20-Poly1305, Camellia,
#       PSK NULL suites), Brainpool curves (RFC 7027) and the PRF-based exporter (RFC 5705); nearest nonterminal <state_start>. The ClientHello offers only TLS 1.3 suites (plus the 0x00ff SCSV, which only signals) and 0x0304 (optionally 0x0303 in <sv_tls12>) in
#       supported_versions, so no TLS 1.2 flight follows; a server that refuses answers with an alert (accepted in every reply state).

# ===================== exchanges and states (client view of the RFC 9846 state machine, A.1) =====================
# START: send ClientHello; the server answers with a ServerHello, a HelloRetryRequest or an alert
# ---- reply states: one exchange per request (the request and one state for the reply classes that select the next state; the families of requests share their reply state) ----
<state_reply_ch> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> <state_start_hrr> | <plain_alerts> | <shs_split_ch>      # the optional dummy change_cipher_spec of D.4 after a HelloRetryRequest is the first alternative of <state_start_hrr>
<state_reply_ch_closed> ::= <state_reply_ch> | <Server:conn_closed>
<state_reply_ch_end> ::= <Server:sh_rec> | <Server:hrr_rec> | <plain_alerts> | <Server:conn_closed>      # a ClientHello whose fault the server may detect later: every reply, a ServerHello or HelloRetryRequest ends the session here (the server may close after its flight, which the states after the ServerHello do not accept)
<state_reply_ch_valid> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> <state_start_hrr> | <plain_alerts> | <Server:conn_closed>      # a VALID ClientHello that a server may refuse without an alert (no common suite, ALPN): every reply, the HelloRetryRequest goes on in <state_start_hrr>
<state_reply_ch_any> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> | <plain_alerts> | <Server:conn_closed>      # a broken ClientHello: every reply the spec allows; the HelloRetryRequest ends the session (the second ClientHello would have to copy the faulty extensions of the first: e.g. a duplicate key_share or early_data without PSK has no typed <ch2_ext_item>, Fandango then found no individual: StepException, turn 5)
<state_reply_chs> ::= <Server:sh_rec> <Server:ccs_rec> <state_wait_ee> | <Server:hrr_rec> <Server:ccs_rec> <state_start_hrr_b> | <plain_alerts>
<state_reply_psk_ch> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk> | <Server:hrr_rec> | <plain_alerts>
<state_reply_xpske> ::= <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk_early> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> <state_start_hrr_psk> | <plain_alerts>
<state_reply_xpske_first> ::= <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk_early> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> | <plain_alerts>      # a HelloRetryRequest ends the session: the second ClientHello would have to keep BOTH identities (see <state_reply_xpske_second>)
<state_reply_xpsk> ::= <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> <state_start_hrr_psk> | <plain_alerts>
<state_reply_xpsk_wrong> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> | <plain_alerts>
<state_reply_xpske_second> ::= <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> | <plain_alerts> | <Server:conn_closed>      # a HelloRetryRequest ends the session: the second ClientHello would have to keep BOTH identities with new binders (4.2.2); <ch2psk_rec> carries only the configured one
<state_reply_nokeyshare> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> <state_start_hrr_psk> | <plain_alerts> | <Server:conn_closed>
<state_reply_ch2> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <plain_alerts> | <shs_split_ch2>
<state_reply_ch2psk> ::= <Server:shp_rec> <Server:ccs_rec>? <state_wait_ee_psk> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <plain_alerts>
<state_reply_ch2_bad> ::= <Server:sh_rec> <Server:ccs_rec>? <state_wait_ee> | <Server:hrr_rec> | <plain_alerts> | <Server:conn_closed>
<reply_any_alert> ::= <plain_alerts> | <Server:conn_closed>
<reply_decode_error> ::= <Server:alert_decode_error_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_illegal_parameter> ::= <Server:alert_illegal_parameter_rec> <Server:conn_closed>? | <Server:alert_negotiation_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_illegal_parameter_sh> ::= <Server:alert_illegal_parameter_rec> <Server:conn_closed>? | <Server:alert_negotiation_rec> <Server:conn_closed>? | <Server:conn_closed> | <Server:sh_rec> <Server:ccs_rec>? <state_wait_abort>      # 4.3.8.2 / 6.2 (reviewer's final decision): a ServerHello that selects the group of the invalid share does not show that the validation was skipped; the abort (alert or close) must follow, a continued handshake is no abort
<state_wait_abort> ::= <si_terminal> | <plain_alerts> | <Server:conn_closed>      # after such a ServerHello: only an alert or the close (wolfSSL sends a plaintext alert / closes; a protected flight would show that the invalid value was accepted)
<reply_missing_extension> ::= <Server:alert_missing_extension_rec> <Server:conn_closed>? | <Server:alert_negotiation_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_no_application_protocol> ::= <Server:alert_no_application_protocol_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_protocol_version> ::= <Server:alert_protocol_version_rec> <Server:conn_closed>? | <Server:alert_negotiation_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_record_overflow> ::= <Server:alert_record_overflow_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<reply_unexpected_message> ::= <Server:alert_unexpected_message_rec> <Server:conn_closed>? | <Server:conn_closed>      # 6.2: the alert is a SHOULD, the close the MUST: a bare close conforms (reviewer's final decision)
<ex_ch> ::= <Client:ch_rec> <state_reply_ch>
<ex_mfl512> ::= <Client:mfl512_rec> <state_reply_ch>
<ex_chsplit> ::= <Client:chsplit_rec> <state_reply_ch_valid>      # a valid ClientHello split over records: a server without a common suite may close without an alert (6.2: the alert is a SHOULD), so every reply is accepted
<ex_chs> ::= <Client:chs_rec> <state_reply_chs>
<ex_bad_zero_hs_ch> ::= <Client:bad_zero_hs_rec> <Client:ch_rec> <state_reply_ch_closed>
<ex_psk_ch> ::= <Client:psk_ch_rec> <state_reply_psk_ch>
<ex_xpske> ::= <Client:xpske_rec> <state_reply_xpske>
<ex_xpskec> ::= <Client:xpskec_rec> <state_reply_xpske>
<ex_xpskea> ::= <Client:xpskea_rec> <state_reply_xpske>
<ex_xpskeac> ::= <Client:xpskeac_rec> <state_reply_xpske>
<ex_xpskeb> ::= <Client:xpskeb_rec> <state_reply_xpske>
# RFC 9846 2.3 / 4.2.10 / D.4 0-RTT: the client sends its early application data RIGHT AFTER the ClientHello, in the same message, before it reads the server's choice: <xpskea_rec> (ClientHello with early_data and one 0-RTT record), <xpskeac_rec> (the same with the dummy change_cipher_spec
# between them) and <xpskeb_rec> (change_cipher_spec and two 0-RTT records). The 0-RTT record is sealed under client_early_traffic_secret of the configured PSK, which is a function of the ClientHello of the SAME message (binder included): an equality where on the ciphertext of the record
# (`where <xpskea_ea_body> == early_app_for(<xpskea_hs>)`, the form of the binder equality), the plaintext derived from the ClientHello. The server then accepts (<eee_rec>, <state_client_flight_early>: more <early_app_rec> under the next sequence numbers, EndOfEarlyData), ignores the early data
# (it must skip the records it cannot decrypt) or answers with a HelloRetryRequest (<state_start_hrr_psk>): all three replies follow 0-RTT records that were really sent (<state_reply_xpske>). The forms <xpske_rec> / <xpskec_rec> without a 0-RTT record stay (early_data offered, no data sent).
# The records after the second one are sent in <state_client_flight_early> (<early_app_rec>+) once the server accepted; a second client MESSAGE right after the ClientHello cannot be planned (turn 7: UNEXPECTED_PARTY in 22 of 23 sessions), which is why the records are part of the ClientHello's message.
<ex_xpsk> ::= <Client:xpsk_rec> <state_reply_xpsk>
<ex_xpskid> ::= <Client:xpskid_rec> <state_reply_xpsk_wrong>
<ex_xpskbd> ::= <Client:xpskbd_rec> <state_reply_xpsk_wrong>
<ex_bad_xpske_second> ::= <Client:bad_xpske_second_rec> <state_reply_xpske_second>
<ex_bad_xpske_first> ::= <Client:bad_xpske_first_rec> <state_reply_xpske_first>
<ex_bad_xpsk_nokeyshare> ::= <Client:bad_xpsk_nokeyshare_rec> <state_reply_nokeyshare>
<ex_ch2> ::= <Client:ccs_ch2_rec>? <Client:ch2_rec> <state_reply_ch2>
# E.4: with an early-data first ClientHello the dummy change_cipher_spec was sent right after it, so none precedes the second ClientHello (one of the two places is enough)
<ex_ch2psk> ::= <Client:ch2psk_rec> <state_reply_ch2psk>
<ex_bad2_random> ::= <Client:bad2_random_rec> <state_reply_ch2_bad>
<ex_bad2_group> ::= <Client:bad2_group_rec> <state_reply_ch2_bad>
<ex_bad2_early> ::= <Client:bad2_early_rec> <state_reply_ch2_bad>
<state_start> ::= <ex_ch> | <ex_mfl512> | <ex_chsplit> | <ex_chs> | <ex_psk_ch> | <ex_xpske> | <ex_xpskec> | <ex_xpskea> | <ex_xpskeac> | <ex_xpskeb> | <ex_xpsk> | <ex_xpskid> | <ex_xpskbd> | <ex_bad_xpsk_nomodes> | <ex_bad_xpsk_notlast> | <ex_bad_xpske_second> | <ex_bad_xpske_first> | <ex_bad_xpsk_nokeyshare> | <ex_bad_legacy_version> | <ex_bad_compression> | <ex_bad_no_signature_algorithms> | <ex_bad_groups_without_key_share> | <ex_bad_key_share_without_groups> | <ex_bad_ccs> | <ex_bad_dup_extension> | <ex_bad_dup_group> | <ex_bad_ks_order> | <ex_bad_ks_dup> | <ex_bad_ks_unlisted> | <ex_bad_sha1_first> | <ex_bad_deprecated_sigalgs> | <ex_bad_early_data_no_psk> | <ex_bad_truncated_hmac> | <ex_bad_ec_point_formats> | <ex_bad_etm_data> | <ex_bad_ca_bad> | <ex_bad_alpn_empty> | <ex_bad_alpn_trunc> | <ex_bad_sni_dup> | <ex_bad_wrong_sni> | <ex_bad_mfl_value> | <ex_bad_record_version> | <ex_bad_split_groups> | <ex_bad_ffdhe8192> | <ex_bad_ffdhe_bad_y> | <ex_bad_ecdhe_bad_point> | <ex_bad_secp_bad_point_alert> | <ex_bad_alpn_mixed> | <ex_bad_cookie_initial> | <ex_bad_no_supported_versions_alert> | <ex_bad_wrong_alpn_alert> | <ex_bad_misaligned_alert> | <ex_bad_zero_hs_ch> | <ex_bad_zero_hs_alert> | <ex_bad_two_alerts> | <ex_bad_undefined_ct> | <ex_bad_big_plain> | <ex_bad_sv_trailing> | <ex_bad_cs_odd> | <ex_bad_early_alert> | <ex_ssl2_hello> | <ex_interleave> | <ex_interleave_sh> | <ex_interleave_hrr> | <ex_bad_sv_unknown_only>
# 4.1.4: a server may answer any ClientHello, a PSK / early_data offer included, with a HelloRetryRequest. The updated second ClientHello (4.2.2: pre_shared_key with a new obfuscated_ticket_age and
# binders over ClientHello1 + HelloRetryRequest + the truncated ClientHello2; early_data removed) is NOT derived (TODO in the omissions block); the session ends at the HelloRetryRequest
<ex_bad_xpsk_nomodes> ::= <Client:bad_xpsk_nomodes_rec> <reply_any_alert>
<ex_bad_xpsk_notlast> ::= <Client:bad_xpsk_notlast_rec> <reply_illegal_parameter>
<ex_bad_legacy_version> ::= <Client:bad_legacy_version_rec> <reply_protocol_version>
# 4.1.1: a server that cannot negotiate a supported set of parameters aborts with handshake_failure (or insufficient_security). The ClientHellos of the requests that break a MUST (reviewer's final decision) offer parameter sets
# (a single suite, a single group, a single signature algorithm) that a server may lack: the order of that check against the check the request breaks is not fixed, so the reply states of those requests also accept this abort.
<alert_negotiation_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_negotiation>
<alert_negotiation> ::= <alert_handshake_failure> | <alert_insufficient_security>
<alert_protocol_version_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_protocol_version>
<ex_bad_compression> ::= <Client:bad_compression_rec> <reply_illegal_parameter>
<ex_bad_no_signature_algorithms> ::= <Client:bad_no_signature_algorithms_rec> <reply_missing_extension>
<ex_bad_groups_without_key_share> ::= <Client:bad_groups_without_key_share_rec> <reply_missing_extension>
<ex_bad_key_share_without_groups> ::= <Client:bad_key_share_without_groups_rec> <reply_missing_extension>
<ex_bad_ccs> ::= <Client:bad_ccs_rec> <reply_unexpected_message>
<alert_illegal_parameter_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_illegal_parameter>
<alert_missing_extension_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_missing_extension>
<alert_unexpected_message_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_unexpected_message>
# after a HelloRetryRequest: the second ClientHello (the server must not retry again)
<state_start_hrr> ::= <Server:ccs_rec> <state_start_hrr_b> | <state_start_hrr_b>
# 4.2.2: the second ClientHello after a HelloRetryRequest to a PSK ClientHello: key_share for the selected group, early_data removed, pre_shared_key updated (age and a binder over ClientHello1 + HelloRetryRequest + the truncated ClientHello2)
<state_start_hrr_psk> ::= <Server:ccs_rec> <state_start_hrr_psk_b> | <state_start_hrr_psk_b>
<state_start_hrr_psk_b> ::= <si_terminal> | <ex_ch2psk> | <ex_close_plain> | <plain_alerts>      # 4.2.10 / 6.2: a server that answered the HelloRetryRequest and then meets a 0-RTT record it cannot skip may end the connection with a PLAINTEXT fatal alert (no traffic key exists yet): Mbed TLS (reviewer's final decision: no mandatory requirement is broken)
<state_start_hrr_b> ::= <si_terminal> | <plain_alerts> | <ex_close_plain> | <ex_ch2> | <ex_bad2_random> | <ex_bad2_group> | <ex_bad2_early>
# 4.2.2 / 4.3.8 / 4.3.10: second ClientHellos that break a mandatory requirement (changed random; a key_share for another group than the selected one; early_data): the spec makes no reaction mandatory
# a second HelloRetryRequest after the second ClientHello (4.1.4: the client then aborts): the server may retry again when it cannot take the share: accepted, the session ends there
# 0-RTT: the server accepted early data (the client sends its early data records until EndOfEarlyData; the server's flight arrives before Fandango's next message, so they come after it) (early_data in EncryptedExtensions): after its Finished the client sends EndOfEarlyData under the early key, then its Finished (A.1 WAIT_EOED)
<state_wait_ee_psk_early> ::= <ex_close> | <Server:eee_rec> <state_wait_finished_early> | <Server:eee_frag_rec>+ <Server:eee_last_rec> <state_wait_finished_early> | <Server:ee_rec> <state_wait_finished> | <Server:ee_frag_rec>+ <Server:ee_last_rec> <state_wait_finished> | <si_terminal>
<state_wait_finished_early> ::= <ex_close> | <Server:sfin_rec> <state_client_flight_early> | <Server:sfin_frag_rec>+ <Server:sfin_last_rec> <state_client_flight_early> | <si_terminal>
<state_client_flight_early> ::= <ex_close> | <ex_cfin_no_eoed> | <ex_early_second_key> | <Client:early_app_rec> <state_client_flight_early> | <Client:eoed_early_rec> <state_client_flight_eoed> | <si_early_continuing> <state_client_flight_early> | <si_terminal>
<state_client_flight_eoed> ::= <ex_close> | <Client:cfin_rec> <state_connected> | <si_early_continuing> <state_client_flight_eoed> | <si_terminal>
# WAIT_EE .. WAIT_FINISHED
<state_wait_ee> ::= <ex_close> | <Server:co_a_rec> <state_client_flight> | <Server:co_b_rec> <state_client_flight_after_cr> | <Server:ee_rec> <state_wait_cert_cr> | <Server:ee_frag_rec>+ <Server:ee_last_rec> <state_wait_cert_cr> | <si_terminal> | <plain_alerts> | <Server:conn_closed>      # 6.2: a fatal error is answered by the close (the alert is a SHOULD); wolfSSL sends its alert for a share it cannot use in plaintext, right after the ServerHello
# A.1 WAIT_EE -> WAIT_FINISHED when a PSK was accepted: no CertificateRequest, Certificate or CertificateVerify (4.4.2: not with a PSK)
<state_wait_ee_psk> ::= <ex_close> | <Server:co_c_rec> <state_client_flight> | <Server:ee_rec> <state_wait_finished> | <Server:ee_frag_rec>+ <Server:ee_last_rec> <state_wait_finished> | <si_terminal>
<state_wait_cert_cr> ::= <ex_close> | <Server:cr_rec> <state_wait_cert_after_cr> | <Server:cr_frag_rec>+ <Server:cr_last_rec> <state_wait_cert_after_cr> | <Server:cert_rec> <state_wait_cv> | <Server:cert_frag_rec>+ <Server:cert_last_rec> <state_wait_cv> | <si_terminal>
<state_wait_cert_after_cr> ::= <ex_close> | <Server:cert_rec> <state_wait_cv_after_cr> | <Server:cert_frag_rec>+ <Server:cert_last_rec> <state_wait_cv_after_cr> | <si_terminal>
<state_wait_cv> ::= <ex_close> | <Server:cv_rec> <state_wait_finished> | <Server:cv_frag_rec>+ <Server:cv_last_rec> <state_wait_finished> | <si_terminal>
<state_wait_cv_after_cr> ::= <ex_close> | <Server:cv_rec> <state_wait_finished_after_cr> | <Server:cv_frag_rec>+ <Server:cv_last_rec> <state_wait_finished_after_cr> | <si_terminal>
<state_wait_finished> ::= <ex_close> | <Server:sfin_rec> <state_client_flight> | <Server:sfin_frag_rec>+ <Server:sfin_last_rec> <state_client_flight> | <si_terminal>
<state_wait_finished_after_cr> ::= <ex_close> | <Server:sfin_rec> <state_client_flight_after_cr> | <Server:sfin_frag_rec>+ <Server:sfin_last_rec> <state_client_flight_after_cr> | <si_terminal>
# client flight 2 (4.4.4): Finished; after a CertificateRequest also Certificate (+ CertificateVerify)
<state_client_flight> ::= <Client:cfin_rec> <state_connected> | <Client:ccs_rec> <Client:cfin_rec> <state_connected> | <si_early_continuing> <state_client_flight> | <si_terminal> | <ex_cfin_bad> | <ex_cflight_unsolicited_cert> | <ex_key_update_before_finished> | <ex_eoed_unsolicited> | <ex_app_data_before_finished> | <ex_close>
# 4.6.1: a server that does not request client authentication may send NewSessionTicket (and 0.5-RTT application data) right after its Finished, before it receives the client Finished
<si_early_continuing> ::= <si_new_session_ticket> | <si_application_data> | <si_key_update_not_requested>
<state_client_flight_after_cr> ::= <ex_close> | <ex_cflight_empty> | <ex_cflight_valid_cert> | <ex_cflight_wrong_cert> | <ex_cflight_untrusted> | <ex_cflight_sha1> | <ex_cflight_md5> | <ex_cflight_no_cert> | <ex_cflight_badctx> | <ex_cflight_badext> | <ex_cflight_badstatus> | <ex_cflight_badku> | <si_early_continuing> <state_client_flight_after_cr> | <si_terminal>
<ex_cflight_empty> ::= <Client:ccs_flight_rec>? <Client:ccert_empty_rec> <state_cflight_after_empty_cert>
<state_cflight_after_empty_cert> ::= <Client:cfin_rec> <state_connected> | <ex_cfin_bad> | <ex_close> | <si_early_continuing> <state_cflight_after_empty_cert> | <si_terminal>
<ex_cflight_valid_cert> ::= <Client:ccs_flight_rec>? <Client:ccert_valid_rec> <state_cflight_after_cert>
# a server that does not reassemble a fragmented handshake message may close (5.1 allows, does not require it): the lenient state accepts every reaction
# a Certificate that is no X.509 certificate (undecodable): the spec names no mandatory alert for it (4.5.1.3 only for an unacceptable chain), so every fatal alert, the close or no reaction is accepted
<ex_cflight_wrong_cert> ::= <Client:ccs_flight_rec>? <Client:ccert_wrong_rec> <state_lenient_after_cert>
# after a certificate the server cannot validate it may reject the connection at any later point, so an alert is not attributable to a later request:
# this state copy leaves out the requests that expect one specific alert (<ex_bad_key_update>, <ex_late_client_hello>)
# 4.5.1.3: a receiver that aborts on an unacceptable chain MUST use a certificate-related alert
<alert_description_cert> ::= <alert_bad_certificate> | <alert_unsupported_certificate> | <alert_certificate_revoked> | <alert_certificate_expired> | <alert_certificate_unknown> | <alert_unknown_ca> | <alert_certificate_required> | <alert_access_denied>
<salert_cert_msg> ::= <alert_level_fatal> <alert_description_cert>
<salert_cert_rec> ::= <ct_application_data> <rec_version_legacy> <salert_cert_ct>
<salert_cert_ct> ::= <salert_cert_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_cert_ct_len>)} rb'[\x00-\xff]'{r16(<salert_cert_ct_len>)} := seal_al_s(<salert_cert_inner>)
<salert_cert_ct_len> ::= <len16>
<salert_cert_inner> ::= <salert_cert_msg> := open_al_s(<salert_cert_ct>)
where n16(<salert_cert_ct_len>) <= 16640
# the same two states for the requests that are not about the certificate itself (any error alert)
<state_lenient_after_cert> ::= <Client:ccv_rec> <state_lenient_after_cv> | <si_early_continuing> <state_lenient_after_cert> | <si_terminal> | <Server:conn_closed>
<state_lenient_after_cv> ::= <Client:cfin_rec> <state_connected_unvalidated> | <si_early_continuing> <state_lenient_after_cv> | <si_terminal> | <Server:conn_closed>
<state_connected_unvalidated> ::= <si_continuing> <state_connected_unvalidated> | <ex_app_data> <state_connected_unvalidated> | <ex_key_update_nr> <state_connected_unvalidated> | <si_terminal> | <ex_close>
<state_cflight_after_cert> ::= <ex_close> | <Client:ccv_rec> <state_cflight_after_cv> | <ex_ccv_bad> | <ex_ccv_badscheme> | <ex_ccv_sha1> | <ex_cflight_no_cv> | <si_early_continuing> <state_cflight_after_cert> | <si_terminal>
<state_cflight_after_cv> ::= <Client:cfin_rec> <state_connected> | <ex_cfin_bad> | <ex_close> | <si_early_continuing> <state_cflight_after_cv> | <si_terminal>

# CONNECTED
<state_connected> ::= <si_continuing> <state_connected> | <ex_close_wrong_level> | <ex_app_data> <state_connected> | <ex_key_update_nr> <state_connected> | <ex_key_update_r> <state_connected_ku_pending> | <ex_key_update_r_twice> | <ex_ku_requested_no_reply> | <si_terminal> | <ex_close> | <ex_bad_key_update> | <ex_late_client_hello> | <ex_bad_ccs_prot> | <ex_bad_hs_empty> | <ex_bad_al_empty> | <ex_bad_zeros> | <ex_bad_seq> | <ex_bad_mac> | <ex_bad_plain_app> | <ex_bad_big_cipher> | <ex_bad_big_app>
# messages the server sends on its own initiative (RFC 9846 4.6, 6, 5.2), each with its valid reply; shared by every state after the handshake
<server_initiative> ::= <si_continuing> | <si_terminal>
<si_continuing> ::= <si_new_session_ticket> | <si_application_data> | <si_key_update_not_requested> | <si_key_update_requested>
<si_new_session_ticket> ::= <Server:nst_rec> | <Server:nst_frag_rec>+ <Server:nst_last_rec>      # 5.1: a NewSessionTicket larger than the maximum fragment length is split over records
<si_application_data> ::= <Server:sapp_rec>
<si_key_update_not_requested> ::= <Server:ku_nr_rec>
<si_key_update_requested> ::= <Server:ku_r_rec> <Client:cku_nr_rec>
# an alert or the closing of the connection ends the session
<si_terminal> ::= <si_alert_fatal> | <si_close_notify> | <si_user_canceled>        # 6.1: a close without a close_notify (or an error alert) breaks the MUST; only after a received fatal alert is a plain close right (<state_closed_after_fatal>)
<si_alert_fatal> ::= <sa_fatal> <Server:conn_closed>?
<si_close_notify> ::= <Server:salert_close_rec> <si_close_notify_reply>
<si_close_notify_reply> ::= <Client:calert_close_rec> <Server:conn_closed>? | <Server:conn_closed> | <Client:capp_rec> <si_close_notify_reply>        # 6.1: closing the write side leaves the read side open: the client may go on sending
<si_user_canceled> ::= <Server:salert_user_canceled_rec> <Server:salert_close_rec> <si_close_notify_reply>
<si_connection_closed> ::= <Server:conn_closed>
<ex_app_data> ::= <Client:capp_rec> | <Client:capp_padded_rec> | <Client:capp_zero_rec>
<ex_key_update_nr> ::= <Client:cku_nr_rec>
# 4.6.3: after an update_requested of its own the client MUST NOT send another one until it has received the peer's KeyUpdate
<ex_key_update_r> ::= <Client:cku_r_rec>
<state_connected_ku_pending> ::= <Server:ku_nr_rec> <state_connected> | <si_new_session_ticket> <state_connected_ku_pending> | <si_application_data> <state_connected_ku_pending> | <si_key_update_requested> <state_connected_ku_pending> | <ex_app_data> <state_connected_ku_pending> | <ex_key_update_nr> <state_connected_ku_pending> | <si_terminal> | <ex_close>
<ex_key_update_r_twice> ::= <Client:cku_r_rec> <Client:cku_r_rec> <state_connected_unvalidated>
# 4.6.3: application data after the peer's update_requested and before the KeyUpdate that answers it
<ex_ku_requested_no_reply> ::= <Server:ku_r_rec> <Client:capp_rec> <state_ku_violation_reply>
<state_ku_violation_reply> ::= <state_connected_unvalidated> | <Server:conn_closed>        # 4.7.3: the spec makes no reaction mandatory, so every reply is accepted: the session goes on, an alert, a close
<ex_late_client_hello> ::= <Client:late_ch_rec> <state_late_ch_reply>
<state_late_ch_reply> ::= <si_continuing> <state_late_ch_reply> | <sa_unexpected_message> <Server:conn_closed>? | <Server:conn_closed>
<ex_bad_key_update> ::= <Client:cku_bad_rec> <state_bad_key_update_reply>
<state_bad_key_update_reply> ::= <si_continuing> <state_bad_key_update_reply> | <sa_illegal_parameter> <Server:conn_closed>? | <Server:conn_closed>
<ex_close> ::= <Client:calert_close_rec> <state_closing> | <Client:calert_user_canceled_rec> <state_after_user_canceled> | <TimerControl:close_timer_start> <state_fatal_pending>
<state_after_user_canceled> ::= <si_continuing> <state_after_user_canceled> | <Client:capp_rec> <state_ku_violation_reply> | <Client:calert_close_rec> <state_closing> | <Server:salert_close_rec> <si_close_notify_reply> | <si_user_canceled> | <si_alert_fatal>
# 6.2: the spec defines no reply to a fatal alert (the receiver closes); a server that stays silent is accepted when the timer expires, the timer is cancelled by whatever arrives
<state_fatal_pending> ::= <si_continuing> <state_fatal_pending> | <Client:calert_fatal_rec> <state_closed_after_fatal> | <si_terminal>      # server messages that arrive while the timer starts are accepted before the alert is sent
<state_closed_after_fatal> ::= <si_continuing> <state_closed_after_fatal> | <si_connection_closed> <TimerControl:close_timer_cancel> | <sa_fatal> <TimerControl:close_timer_cancel> | <sa_fatal> <Server:conn_closed> <TimerControl:close_timer_cancel> | <Server:salert_close_rec> <TimerControl:close_timer_cancel> | <Server:salert_close_rec> <Server:conn_closed> <TimerControl:close_timer_cancel> | <TimerEvent:close_timer_expired>
# 6 / 6.1 / 6.2 the client's alert in <state_start_hrr> (after a HelloRetryRequest, before any traffic key exists): a plaintext alert record: an error alert (every description of <alert_description_sent>), close_notify, or
# user_canceled followed by close_notify (6.1: user_canceled MUST be followed by a close_notify; one message of two records, two client records in a row cannot be planned). 6.2: the spec defines no reply to an alert
# (the receiver closes, the alert it sends back is a SHOULD): the server's plaintext alerts, the close, or silence (a timer) are accepted.
<calert_plain_fatal_rec> ::= <ct_alert> <rec_version_legacy> b"\x00\x02" <alert_level_fatal> <alert_description_sent>
<calert_plain_close_rec> ::= <ct_alert> <rec_version_legacy> b"\x00\x02" <alert_level_warning> <alert_close_notify>
<calert_plain_ucc_rec> ::= <ct_alert> <rec_version_legacy> b"\x00\x02" <alert_level_warning> <alert_user_canceled> <ct_alert> <rec_version_legacy> b"\x00\x02" <alert_level_warning> <alert_close_notify>
<ex_close_plain> ::= <TimerControl:pc_timer_start> <state_plain_pending>
<state_plain_pending> ::= <Client:calert_plain_fatal_rec> <state_plain_closed> | <Client:calert_plain_close_rec> <state_plain_closed> | <Client:calert_plain_ucc_rec> <state_plain_closed> | <si_terminal>
<state_plain_closed> ::= <Server:conn_closed> <TimerControl:pc_timer_cancel> | <Server:alert_plain_rec> <TimerControl:pc_timer_cancel> | <Server:alert_plain_rec> <Server:conn_closed> <TimerControl:pc_timer_cancel> | <Server:alert_plain_uc_rec> <Server:alert_plain_cn_rec> <TimerControl:pc_timer_cancel> | <TimerEvent:pc_timer_expired>
<pc_timer_start> ::= <timer_start>
<pc_timer_cancel> ::= <timer_cancel>
<pc_timer_expired> ::= <timer_expired>
where all(str(<s>..<timer_timeout>) == TIMER_S for <s> in *<pc_timer_start>)
where all(str(<s>..<timer_id>) == '4' for <s> in *<pc_timer_start>)
where all(str(<c>..<timer_id>) == '4' for <c> in *<pc_timer_cancel>)
where all(str(<e>..<timer_id>) == '4' for <e> in *<pc_timer_expired>)
<close_timer_start> ::= <timer_start>
<close_timer_cancel> ::= <timer_cancel>
<close_timer_expired> ::= <timer_expired>
where all(str(<s>..<timer_timeout>) == TIMER_S for <s> in *<close_timer_start>)
where all(str(<s>..<timer_id>) == '1' for <s> in *<close_timer_start>)
where all(str(<c>..<timer_id>) == '1' for <c> in *<close_timer_cancel>)
where all(str(<e>..<timer_id>) == '1' for <e> in *<close_timer_expired>)
<state_closing> ::= <si_continuing> <state_closing> | <Client:capp_rec> <state_closing> | <Server:salert_close_rec> <Server:conn_closed>? | <si_user_canceled> | <si_alert_fatal>

# ===================== requests that break a mandatory requirement on the ClientHello (each its own nonterminal; reply: every reply the spec allows) =====================
# extension forms used only by these requests
<et_early_data_x> ::= b"\x00\x2a"
<et_truncated_hmac> ::= b"\x00\x04"
<alert_decode_error_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_decode_error>
# 4.3 / 4.3.7: the extension type appears twice in the block / a duplicate entry in supported_groups
<bad_dup_extension_rec> ::= <ct_handshake> <ch_rec_version> <bad_dup_extension_rec_len> <bad_dup_extension_hs>
<bad_dup_extension_rec_len> ::= <len16>
<bad_dup_extension_hs> ::= b"\x01" <bad_dup_extension_hs_len> <bad_dup_extension_body>
<bad_dup_extension_hs_len> ::= <len24>
<bad_dup_extension_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_dup_extension_extensions>
<bad_dup_extension_extensions> ::= <bad_dup_extension_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_signature_algorithms>
<bad_dup_extension_ext_len> ::= <len16>
where <bad_dup_extension_rec_len> == uint16(tlen(<bad_dup_extension_hs>))
where <bad_dup_extension_hs_len> == uint24(tlen(<bad_dup_extension_body>))
where <bad_dup_extension_ext_len> == uint16(tlen(<bad_dup_extension_extensions>) - 2)
<ex_bad_dup_extension> ::= <Client:bad_dup_extension_rec> <state_reply_ch_any>
<ch_ext_supported_groups_dup> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519> <named_group_x25519>
where forall <e> in <ch_ext_supported_groups_dup>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_dup>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
<bad_dup_group_rec> ::= <ct_handshake> <ch_rec_version> <bad_dup_group_rec_len> <bad_dup_group_hs>
<bad_dup_group_rec_len> ::= <len16>
<bad_dup_group_hs> ::= b"\x01" <bad_dup_group_hs_len> <bad_dup_group_body>
<bad_dup_group_hs_len> ::= <len24>
<bad_dup_group_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_dup_group_extensions>
<bad_dup_group_extensions> ::= <bad_dup_group_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_dup> <ch_ext_key_share_x25519>
<bad_dup_group_ext_len> ::= <len16>
where <bad_dup_group_rec_len> == uint16(tlen(<bad_dup_group_hs>))
where <bad_dup_group_hs_len> == uint24(tlen(<bad_dup_group_body>))
where <bad_dup_group_ext_len> == uint16(tlen(<bad_dup_group_extensions>) - 2)
<ex_bad_dup_group> ::= <Client:bad_dup_group_rec> <state_reply_ch_any>
# 4.3.1: a ClientHello without supported_versions (only TLS 1.3 suites are offered: a server that supports TLS 1.2 has nothing to negotiate)
<bad_no_supported_versions_rec> ::= <ct_handshake> <ch_rec_version> <bad_no_supported_versions_rec_len> <bad_no_supported_versions_hs>
<bad_no_supported_versions_rec_len> ::= <len16>
<bad_no_supported_versions_hs> ::= b"\x01" <bad_no_supported_versions_hs_len> <bad_no_supported_versions_body>
<bad_no_supported_versions_hs_len> ::= <len24>
<bad_no_supported_versions_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_no_supported_versions_extensions>
<bad_no_supported_versions_extensions> ::= <bad_no_supported_versions_ext_len> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_no_supported_versions_ext_len> ::= <len16>
where <bad_no_supported_versions_rec_len> == uint16(tlen(<bad_no_supported_versions_hs>))
where <bad_no_supported_versions_hs_len> == uint24(tlen(<bad_no_supported_versions_body>))
where <bad_no_supported_versions_ext_len> == uint16(tlen(<bad_no_supported_versions_extensions>) - 2)
<ex_bad_no_supported_versions_alert> ::= <Client:bad_no_supported_versions_rec> <reply_any_alert>
# 4.3.8: key_share entries in another order than supported_groups; two entries for one group; an entry for a group that supported_groups omits
<ch_ext_key_share_secp256r1_x25519> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_secp256r1> <ks_entry_x25519>
<ch_ext_key_share_x25519_x25519> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_x25519> <ks_entry_x25519_dup>
<ks_entry_x25519_dup> ::= <named_group_x25519> <ks_key_len_x25519> <ks_key_x25519_dup>
<ks_key_x25519_dup> ::= rb'[\x00-\xff]{32}' := last_pub(0x001d)      # the same public value twice: the server may use either entry
where forall <e> in <ch_ext_key_share_secp256r1_x25519>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_secp256r1_x25519>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_key_share_x25519_x25519>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_x25519_x25519>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<bad_ks_order_rec> ::= <ct_handshake> <ch_rec_version> <bad_ks_order_rec_len> <bad_ks_order_hs>
<bad_ks_order_rec_len> ::= <len16>
<bad_ks_order_hs> ::= b"\x01" <bad_ks_order_hs_len> <bad_ks_order_body>
<bad_ks_order_hs_len> ::= <len24>
<bad_ks_order_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ks_order_extensions>
<bad_ks_order_extensions> ::= <bad_ks_order_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519_secp256r1> <ch_ext_key_share_secp256r1_x25519>
<bad_ks_order_ext_len> ::= <len16>
where <bad_ks_order_rec_len> == uint16(tlen(<bad_ks_order_hs>))
where <bad_ks_order_hs_len> == uint24(tlen(<bad_ks_order_body>))
where <bad_ks_order_ext_len> == uint16(tlen(<bad_ks_order_extensions>) - 2)
<ex_bad_ks_order> ::= <Client:bad_ks_order_rec> <state_reply_ch_any>
<bad_ks_dup_rec> ::= <ct_handshake> <ch_rec_version> <bad_ks_dup_rec_len> <bad_ks_dup_hs>
<bad_ks_dup_rec_len> ::= <len16>
<bad_ks_dup_hs> ::= b"\x01" <bad_ks_dup_hs_len> <bad_ks_dup_body>
<bad_ks_dup_hs_len> ::= <len24>
<bad_ks_dup_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ks_dup_extensions>
<bad_ks_dup_extensions> ::= <bad_ks_dup_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519> <ch_ext_key_share_x25519_x25519>
<bad_ks_dup_ext_len> ::= <len16>
where <bad_ks_dup_rec_len> == uint16(tlen(<bad_ks_dup_hs>))
where <bad_ks_dup_hs_len> == uint24(tlen(<bad_ks_dup_body>))
where <bad_ks_dup_ext_len> == uint16(tlen(<bad_ks_dup_extensions>) - 2)
<ex_bad_ks_dup> ::= <Client:bad_ks_dup_rec> <state_reply_ch_any>
<ch_ext_key_share_x25519_secp384r1> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_x25519> <ks_entry_secp384r1>
where forall <e> in <ch_ext_key_share_x25519_secp384r1>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_x25519_secp384r1>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<bad_ks_unlisted_rec> ::= <ct_handshake> <ch_rec_version> <bad_ks_unlisted_rec_len> <bad_ks_unlisted_hs>
<bad_ks_unlisted_rec_len> ::= <len16>
<bad_ks_unlisted_hs> ::= b"\x01" <bad_ks_unlisted_hs_len> <bad_ks_unlisted_body>
<bad_ks_unlisted_hs_len> ::= <len24>
<bad_ks_unlisted_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ks_unlisted_extensions>
<bad_ks_unlisted_extensions> ::= <bad_ks_unlisted_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519_secp256r1_any> <ch_ext_key_share_x25519_secp384r1>
<bad_ks_unlisted_ext_len> ::= <len16>
where <bad_ks_unlisted_rec_len> == uint16(tlen(<bad_ks_unlisted_hs>))
where <bad_ks_unlisted_hs_len> == uint24(tlen(<bad_ks_unlisted_body>))
where <bad_ks_unlisted_ext_len> == uint16(tlen(<bad_ks_unlisted_extensions>) - 2)
<ex_bad_ks_unlisted> ::= <Client:bad_ks_unlisted_rec> <state_reply_ch_any>
# 4.3.3: SHA-1 schemes MUST be listed at lowest priority; MD5, SHA-224 and DSA pairs MUST NOT be offered
<ch_ext_sigalgs_sha1_first> ::= <et_signature_algorithms> <ext_len> <sigalgs_x_len> <sig_ecdsa_sha1> <sig_rsa_pkcs1_sha1> <sig_ecdsa_secp256r1_sha256>
<ch_ext_sigalgs_deprecated> ::= <et_signature_algorithms> <ext_len> <sigalgs_x_len> <sig_md5_rsa> <sig_sha224_ecdsa> <sig_dsa_sha256> <sig_ecdsa_secp256r1_sha256>
<sigalgs_x_len> ::= <len16>
<sig_md5_rsa> ::= b"\x01\x01"
<sig_sha224_ecdsa> ::= b"\x03\x03"
<sig_dsa_sha256> ::= b"\x04\x02"
where forall <e> in <ch_ext_sigalgs_sha1_first>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_sigalgs_sha1_first>: <e>.<sigalgs_x_len> == uint16(tlen(<e>) - 6)
where forall <e> in <ch_ext_sigalgs_deprecated>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_sigalgs_deprecated>: <e>.<sigalgs_x_len> == uint16(tlen(<e>) - 6)
<bad_sha1_first_rec> ::= <ct_handshake> <ch_rec_version> <bad_sha1_first_rec_len> <bad_sha1_first_hs>
<bad_sha1_first_rec_len> ::= <len16>
<bad_sha1_first_hs> ::= b"\x01" <bad_sha1_first_hs_len> <bad_sha1_first_body>
<bad_sha1_first_hs_len> ::= <len24>
<bad_sha1_first_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_sha1_first_extensions>
<bad_sha1_first_extensions> ::= <bad_sha1_first_ext_len> <ch_ext_supported_versions> <ch_ext_sigalgs_sha1_first> <grp_x25519_secp256r1_both_shares>
<bad_sha1_first_ext_len> ::= <len16>
where <bad_sha1_first_rec_len> == uint16(tlen(<bad_sha1_first_hs>))
where <bad_sha1_first_hs_len> == uint24(tlen(<bad_sha1_first_body>))
where <bad_sha1_first_ext_len> == uint16(tlen(<bad_sha1_first_extensions>) - 2)
<ex_bad_sha1_first> ::= <Client:bad_sha1_first_rec> <state_reply_ch_any>
<bad_deprecated_sigalgs_rec> ::= <ct_handshake> <ch_rec_version> <bad_deprecated_sigalgs_rec_len> <bad_deprecated_sigalgs_hs>
<bad_deprecated_sigalgs_rec_len> ::= <len16>
<bad_deprecated_sigalgs_hs> ::= b"\x01" <bad_deprecated_sigalgs_hs_len> <bad_deprecated_sigalgs_body>
<bad_deprecated_sigalgs_hs_len> ::= <len24>
<bad_deprecated_sigalgs_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_deprecated_sigalgs_extensions>
<bad_deprecated_sigalgs_extensions> ::= <bad_deprecated_sigalgs_ext_len> <ch_ext_supported_versions> <ch_ext_sigalgs_deprecated> <grp_x25519_secp256r1_both_shares>
<bad_deprecated_sigalgs_ext_len> ::= <len16>
where <bad_deprecated_sigalgs_rec_len> == uint16(tlen(<bad_deprecated_sigalgs_hs>))
where <bad_deprecated_sigalgs_hs_len> == uint24(tlen(<bad_deprecated_sigalgs_body>))
where <bad_deprecated_sigalgs_ext_len> == uint16(tlen(<bad_deprecated_sigalgs_extensions>) - 2)
<ex_bad_deprecated_sigalgs> ::= <Client:bad_deprecated_sigalgs_rec> <state_reply_ch_any>
# 4.3.10: early_data without pre_shared_key
<ch_ext_early_data> ::= <et_early_data_x> <ext_len>
where forall <e> in <ch_ext_early_data>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_early_data_no_psk_rec> ::= <ct_handshake> <ch_rec_version> <bad_early_data_no_psk_rec_len> <bad_early_data_no_psk_hs>
<bad_early_data_no_psk_rec_len> ::= <len16>
<bad_early_data_no_psk_hs> ::= b"\x01" <bad_early_data_no_psk_hs_len> <bad_early_data_no_psk_body>
<bad_early_data_no_psk_hs_len> ::= <len24>
<bad_early_data_no_psk_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_early_data_no_psk_extensions>
<bad_early_data_no_psk_extensions> ::= <bad_early_data_no_psk_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_early_data>
<bad_early_data_no_psk_ext_len> ::= <len16>
where <bad_early_data_no_psk_rec_len> == uint16(tlen(<bad_early_data_no_psk_hs>))
where <bad_early_data_no_psk_hs_len> == uint24(tlen(<bad_early_data_no_psk_body>))
where <bad_early_data_no_psk_ext_len> == uint16(tlen(<bad_early_data_no_psk_extensions>) - 2)
<ex_bad_early_data_no_psk> ::= <Client:bad_early_data_no_psk_rec> <state_reply_ch_any>
# RFC 6066 7 / Appendix E: truncated_hmac MUST NOT be used with TLS 1.3; RFC 8422 4: ECC extensions MUST NOT be sent without an ECC cipher suite; RFC 7366 2: encrypt_then_mac data MUST be empty
<ch_ext_truncated_hmac> ::= <et_truncated_hmac> <ext_len>
<ch_ext_etm_data> ::= <et_encrypt_then_mac> <ext_len> b"\x00"
where forall <e> in <ch_ext_truncated_hmac>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_etm_data>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_truncated_hmac_rec> ::= <ct_handshake> <ch_rec_version> <bad_truncated_hmac_rec_len> <bad_truncated_hmac_hs>
<bad_truncated_hmac_rec_len> ::= <len16>
<bad_truncated_hmac_hs> ::= b"\x01" <bad_truncated_hmac_hs_len> <bad_truncated_hmac_body>
<bad_truncated_hmac_hs_len> ::= <len24>
<bad_truncated_hmac_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_truncated_hmac_extensions>
<bad_truncated_hmac_extensions> ::= <bad_truncated_hmac_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_truncated_hmac>
<bad_truncated_hmac_ext_len> ::= <len16>
where <bad_truncated_hmac_rec_len> == uint16(tlen(<bad_truncated_hmac_hs>))
where <bad_truncated_hmac_hs_len> == uint24(tlen(<bad_truncated_hmac_body>))
where <bad_truncated_hmac_ext_len> == uint16(tlen(<bad_truncated_hmac_extensions>) - 2)
<ex_bad_truncated_hmac> ::= <Client:bad_truncated_hmac_rec> <state_reply_ch_any>
<bad_ec_point_formats_rec> ::= <ct_handshake> <ch_rec_version> <bad_ec_point_formats_rec_len> <bad_ec_point_formats_hs>
<bad_ec_point_formats_rec_len> ::= <len16>
<bad_ec_point_formats_hs> ::= b"\x01" <bad_ec_point_formats_hs_len> <bad_ec_point_formats_body>
<bad_ec_point_formats_hs_len> ::= <len24>
<bad_ec_point_formats_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ec_point_formats_extensions>
<bad_ec_point_formats_extensions> ::= <bad_ec_point_formats_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_ec_point_formats>
<bad_ec_point_formats_ext_len> ::= <len16>
where <bad_ec_point_formats_rec_len> == uint16(tlen(<bad_ec_point_formats_hs>))
where <bad_ec_point_formats_hs_len> == uint24(tlen(<bad_ec_point_formats_body>))
where <bad_ec_point_formats_ext_len> == uint16(tlen(<bad_ec_point_formats_extensions>) - 2)
<ex_bad_ec_point_formats> ::= <Client:bad_ec_point_formats_rec> <state_reply_ch_any>
<bad_etm_data_rec> ::= <ct_handshake> <ch_rec_version> <bad_etm_data_rec_len> <bad_etm_data_hs>
<bad_etm_data_rec_len> ::= <len16>
<bad_etm_data_hs> ::= b"\x01" <bad_etm_data_hs_len> <bad_etm_data_body>
<bad_etm_data_hs_len> ::= <len24>
<bad_etm_data_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_etm_data_extensions>
<bad_etm_data_extensions> ::= <bad_etm_data_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_etm_data>
<bad_etm_data_ext_len> ::= <len16>
where <bad_etm_data_rec_len> == uint16(tlen(<bad_etm_data_hs>))
where <bad_etm_data_hs_len> == uint24(tlen(<bad_etm_data_body>))
where <bad_etm_data_ext_len> == uint16(tlen(<bad_etm_data_extensions>) - 2)
<ex_bad_etm_data> ::= <Client:bad_etm_data_rec> <state_reply_ch_any>
# RFC 9846 4.2.4: DistinguishedName authorities<3..2^16-1>, DistinguishedName opaque<1..2^16-1>: an empty list, or a list with an empty DistinguishedName (decode_error is the spec's reaction to a length outside the range, 6.2:
# the alert is a SHOULD); support for the extension is not shown, so every reply is accepted (a server that ignores the extension answers a ServerHello)
<ch_ext_ca_empty_list> ::= <et_certificate_authorities> <ext_len> b"\x00\x00"
<ch_ext_ca_empty_dn> ::= <et_certificate_authorities> <ext_len> <cae_list_len> <cae_len1> <cae_der1> b"\x00\x00"
<cae_list_len> ::= <len16>
<cae_len1> ::= <len16>
<cae_der1> ::= <dn_name>
where <cae_list_len> == uint16(tlen(<ch_ext_ca_empty_dn>) - 6)
where <cae_len1> == uint16(tlen(<cae_der1>))
<ch_ext_ca_bad> ::= <ch_ext_ca_empty_list> | <ch_ext_ca_empty_dn>
where forall <e> in <ch_ext_ca_empty_list>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_ca_empty_dn>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_ca_bad_rec> ::= <ct_handshake> <ch_rec_version> <bad_ca_bad_rec_len> <bad_ca_bad_hs>
<bad_ca_bad_rec_len> ::= <len16>
<bad_ca_bad_hs> ::= b"\x01" <bad_ca_bad_hs_len> <bad_ca_bad_body>
<bad_ca_bad_hs_len> ::= <len24>
<bad_ca_bad_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ca_bad_extensions>
<bad_ca_bad_extensions> ::= <bad_ca_bad_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_ca_bad>
<bad_ca_bad_ext_len> ::= <len16>
where <bad_ca_bad_rec_len> == uint16(tlen(<bad_ca_bad_hs>))
where <bad_ca_bad_hs_len> == uint24(tlen(<bad_ca_bad_body>))
where <bad_ca_bad_ext_len> == uint16(tlen(<bad_ca_bad_extensions>) - 2)
<ex_bad_ca_bad> ::= <Client:bad_ca_bad_rec> <state_reply_ch_any>
# RFC 7301 3.1: ProtocolName MUST NOT be empty, no truncated names
<ch_ext_alpn_empty> ::= <et_alpn> <ext_len> b"\x00\x04\x00\x02h2"
<ch_ext_alpn_trunc> ::= <et_alpn> <ext_len> b"\x00\x03\x05h2"
where forall <e> in <ch_ext_alpn_empty>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_alpn_trunc>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_alpn_empty_rec> ::= <ct_handshake> <ch_rec_version> <bad_alpn_empty_rec_len> <bad_alpn_empty_hs>
<bad_alpn_empty_rec_len> ::= <len16>
<bad_alpn_empty_hs> ::= b"\x01" <bad_alpn_empty_hs_len> <bad_alpn_empty_body>
<bad_alpn_empty_hs_len> ::= <len24>
<bad_alpn_empty_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_alpn_empty_extensions>
<bad_alpn_empty_extensions> ::= <bad_alpn_empty_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_alpn_empty>
<bad_alpn_empty_ext_len> ::= <len16>
where <bad_alpn_empty_rec_len> == uint16(tlen(<bad_alpn_empty_hs>))
where <bad_alpn_empty_hs_len> == uint24(tlen(<bad_alpn_empty_body>))
where <bad_alpn_empty_ext_len> == uint16(tlen(<bad_alpn_empty_extensions>) - 2)
<ex_bad_alpn_empty> ::= <Client:bad_alpn_empty_rec> <state_reply_ch_any>
<bad_alpn_trunc_rec> ::= <ct_handshake> <ch_rec_version> <bad_alpn_trunc_rec_len> <bad_alpn_trunc_hs>
<bad_alpn_trunc_rec_len> ::= <len16>
<bad_alpn_trunc_hs> ::= b"\x01" <bad_alpn_trunc_hs_len> <bad_alpn_trunc_body>
<bad_alpn_trunc_hs_len> ::= <len24>
<bad_alpn_trunc_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_alpn_trunc_extensions>
<bad_alpn_trunc_extensions> ::= <bad_alpn_trunc_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_alpn_trunc>
<bad_alpn_trunc_ext_len> ::= <len16>
where <bad_alpn_trunc_rec_len> == uint16(tlen(<bad_alpn_trunc_hs>))
where <bad_alpn_trunc_hs_len> == uint24(tlen(<bad_alpn_trunc_body>))
where <bad_alpn_trunc_ext_len> == uint16(tlen(<bad_alpn_trunc_extensions>) - 2)
<ex_bad_alpn_trunc> ::= <Client:bad_alpn_trunc_rec> <state_reply_ch_any>
# RFC 7301 3.1 / 3.2: a ProtocolNameList that mixes an unknown name with a supported one (either order): the server skips the unknown name and selects the supported one
<ch_ext_alpn_mixed> ::= <ch_ext_alpn_mixed_a> | <ch_ext_alpn_mixed_b>
<ch_ext_alpn_mixed_a> ::= <et_alpn> <ext_len> <alpnma_list_len> <alpnma_len1> <alpnma_name1> <alpnma_len2> <alpnma_name2>
<alpnma_list_len> ::= <len16>
<alpnma_len1> ::= <len8>
<alpnma_len2> ::= <len8>
<alpnma_name1> ::= rb'[a-z0-9/.]+' := wrong_alpn_name()
<alpnma_name2> ::= rb'[\x00-\xff]+' := random.choice(ALPN_PROTOCOLS).encode()
where <alpnma_list_len> == uint16(tlen(<ch_ext_alpn_mixed_a>) - 6)
where <alpnma_len1> == uint8(tlen(<alpnma_name1>))
where <alpnma_len2> == uint8(tlen(<alpnma_name2>))
<ch_ext_alpn_mixed_b> ::= <et_alpn> <ext_len> <alpnmb_list_len> <alpnmb_len1> <alpnmb_name1> <alpnmb_len2> <alpnmb_name2>
<alpnmb_list_len> ::= <len16>
<alpnmb_len1> ::= <len8>
<alpnmb_len2> ::= <len8>
<alpnmb_name1> ::= rb'[\x00-\xff]+' := random.choice(ALPN_PROTOCOLS).encode()
<alpnmb_name2> ::= rb'[a-z0-9/.]+' := wrong_alpn_name()
where <alpnmb_list_len> == uint16(tlen(<ch_ext_alpn_mixed_b>) - 6)
where <alpnmb_len1> == uint8(tlen(<alpnmb_name1>))
where <alpnmb_len2> == uint8(tlen(<alpnmb_name2>))
where forall <e> in <ch_ext_alpn_mixed_a>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_alpn_mixed_b>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_alpn_mixed_rec> ::= <ct_handshake> <ch_rec_version> <bad_alpn_mixed_rec_len> <bad_alpn_mixed_hs>
<bad_alpn_mixed_rec_len> ::= <len16>
<bad_alpn_mixed_hs> ::= b"\x01" <bad_alpn_mixed_hs_len> <bad_alpn_mixed_body>
<bad_alpn_mixed_hs_len> ::= <len24>
<bad_alpn_mixed_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_alpn_mixed_extensions>
<bad_alpn_mixed_extensions> ::= <bad_alpn_mixed_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_alpn_mixed>
<bad_alpn_mixed_ext_len> ::= <len16>
where <bad_alpn_mixed_rec_len> == uint16(tlen(<bad_alpn_mixed_hs>))
where <bad_alpn_mixed_hs_len> == uint24(tlen(<bad_alpn_mixed_body>))
where <bad_alpn_mixed_ext_len> == uint16(tlen(<bad_alpn_mixed_extensions>) - 2)
<ex_bad_alpn_mixed> ::= <Client:bad_alpn_mixed_rec> <state_reply_ch_valid>      # a valid offer (an unknown and a supported name): the HelloRetryRequest goes on in <state_start_hrr>
# RFC 6066 3: ServerNameList MUST NOT contain two names of the same type
<ch_ext_sni_dup> ::= <et_server_name> <ext_len> <sni2_list_len> <sni_name_type_host_name> <sni2_len1> <sni2_name1> <sni_name_type_host_name> <sni2_len2> <sni2_name2>
<sni2_list_len> ::= <len16>
<sni2_len1> ::= <len16>
<sni2_len2> ::= <len16>
<sni2_name1> ::= rb'[\x00-\xff]+' := random.choice(SERVER_NAMES).encode()
<sni2_name2> ::= rb'[\x00-\xff]+' := random.choice(SERVER_NAMES).encode()
where <sni2_list_len> == uint16(tlen(<ch_ext_sni_dup>) - 6)
where <sni2_len1> == uint16(tlen(<sni2_name1>))
where <sni2_len2> == uint16(tlen(<sni2_name2>))
where forall <e> in <ch_ext_sni_dup>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_sni_dup_rec> ::= <ct_handshake> <ch_rec_version> <bad_sni_dup_rec_len> <bad_sni_dup_hs>
<bad_sni_dup_rec_len> ::= <len16>
<bad_sni_dup_hs> ::= b"\x01" <bad_sni_dup_hs_len> <bad_sni_dup_body>
<bad_sni_dup_hs_len> ::= <len24>
<bad_sni_dup_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_sni_dup_extensions>
<bad_sni_dup_extensions> ::= <bad_sni_dup_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_sni_dup>
<bad_sni_dup_ext_len> ::= <len16>
where <bad_sni_dup_rec_len> == uint16(tlen(<bad_sni_dup_hs>))
where <bad_sni_dup_hs_len> == uint24(tlen(<bad_sni_dup_body>))
where <bad_sni_dup_ext_len> == uint16(tlen(<bad_sni_dup_extensions>) - 2)
<ex_bad_sni_dup> ::= <Client:bad_sni_dup_rec> <state_reply_ch_any>
# RFC 6066 3 / RFC 7301 3.2: wrong values (second kind of request): an unknown server name (the server may ignore it or send unrecognized_name); a protocol list without a common protocol (no_application_protocol)
<bad_wrong_sni_rec> ::= <ct_handshake> <ch_rec_version> <bad_wrong_sni_rec_len> <bad_wrong_sni_hs>
<bad_wrong_sni_rec_len> ::= <len16>
<bad_wrong_sni_hs> ::= b"\x01" <bad_wrong_sni_hs_len> <bad_wrong_sni_body>
<bad_wrong_sni_hs_len> ::= <len24>
<bad_wrong_sni_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_wrong_sni_extensions>
<bad_wrong_sni_extensions> ::= <bad_wrong_sni_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_sni_wrong>
<bad_wrong_sni_ext_len> ::= <len16>
where <bad_wrong_sni_rec_len> == uint16(tlen(<bad_wrong_sni_hs>))
where <bad_wrong_sni_hs_len> == uint24(tlen(<bad_wrong_sni_body>))
where <bad_wrong_sni_ext_len> == uint16(tlen(<bad_wrong_sni_extensions>) - 2)
<ex_bad_wrong_sni> ::= <Client:bad_wrong_sni_rec> <state_reply_ch_any>
<bad_wrong_alpn_rec> ::= <ct_handshake> <ch_rec_version> <bad_wrong_alpn_rec_len> <bad_wrong_alpn_hs>
<bad_wrong_alpn_rec_len> ::= <len16>
<bad_wrong_alpn_hs> ::= b"\x01" <bad_wrong_alpn_hs_len> <bad_wrong_alpn_body>
<bad_wrong_alpn_hs_len> ::= <len24>
<bad_wrong_alpn_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_wrong_alpn_extensions>
<bad_wrong_alpn_extensions> ::= <bad_wrong_alpn_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_alpn_wrong>
<bad_wrong_alpn_ext_len> ::= <len16>
where <bad_wrong_alpn_rec_len> == uint16(tlen(<bad_wrong_alpn_hs>))
where <bad_wrong_alpn_hs_len> == uint24(tlen(<bad_wrong_alpn_body>))
where <bad_wrong_alpn_ext_len> == uint16(tlen(<bad_wrong_alpn_extensions>) - 2)
<ex_bad_wrong_alpn_alert> ::= <Client:bad_wrong_alpn_rec> <reply_no_application_protocol>
<alert_no_application_protocol_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_no_application_protocol>
# RFC 6066 4: a maximum_fragment_length value outside 1..4: illegal_parameter
<ch_ext_mfl_bad> ::= <et_max_fragment_length> <ext_len> <mfl_bad>
<mfl_bad> ::= b"\x00" | b"\x05" | b"\xff"
where forall <e> in <ch_ext_mfl_bad>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<bad_mfl_value_rec> ::= <ct_handshake> <ch_rec_version> <bad_mfl_value_rec_len> <bad_mfl_value_hs>
<bad_mfl_value_rec_len> ::= <len16>
<bad_mfl_value_hs> ::= b"\x01" <bad_mfl_value_hs_len> <bad_mfl_value_body>
<bad_mfl_value_hs_len> ::= <len24>
<bad_mfl_value_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_mfl_value_extensions>
<bad_mfl_value_extensions> ::= <bad_mfl_value_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_mfl_bad>
<bad_mfl_value_ext_len> ::= <len16>
where <bad_mfl_value_rec_len> == uint16(tlen(<bad_mfl_value_hs>))
where <bad_mfl_value_hs_len> == uint24(tlen(<bad_mfl_value_body>))
where <bad_mfl_value_ext_len> == uint16(tlen(<bad_mfl_value_extensions>) - 2)
# every reply is accepted (reviewer's decision): RFC 6066 4's MUST binds a server that implements max_fragment_length, which nothing earlier in the session shows
<ex_bad_mfl_value> ::= <Client:bad_mfl_value_rec> <state_reply_ch_any>
# RFC 9846 Appendix E / 5.1: a record version below 0x0300
<bad_rec_version> ::= b"\x02\xff" | b"\x01\x01" | b"\x00\x00"
<bad_record_version_rec> ::= <ct_handshake> <bad_rec_version> <bad_record_version_rec_len> <bad_record_version_hs>
<bad_record_version_rec_len> ::= <len16>
<bad_record_version_hs> ::= b"\x01" <bad_record_version_hs_len> <bad_record_version_body>
<bad_record_version_hs_len> ::= <len24>
<bad_record_version_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_record_version_extensions>
<bad_record_version_extensions> ::= <bad_record_version_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_record_version_ext_len> ::= <len16>
where <bad_record_version_rec_len> == uint16(tlen(<bad_record_version_hs>))
where <bad_record_version_hs_len> == uint24(tlen(<bad_record_version_body>))
where <bad_record_version_ext_len> == uint16(tlen(<bad_record_version_extensions>) - 2)
<ex_bad_record_version> ::= <Client:bad_record_version_rec> <state_reply_ch_any>
# 5.1: a ClientHello record that carries bytes after the message (must align with a record boundary): unexpected_message
<bad_align_tail_bytes> ::= b"\x14\x00\x00" | b"\x18\x00"
<bad_misaligned_rec> ::= <ct_handshake> <ch_rec_version> <bad_misaligned_rec_len> <bad_misaligned_hs> <bad_misaligned_tail>
<bad_misaligned_rec_len> ::= <len16>
<bad_misaligned_hs> ::= b"\x01" <bad_misaligned_hs_len> <bad_misaligned_body>
<bad_misaligned_hs_len> ::= <len24>
<bad_misaligned_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_misaligned_extensions>
<bad_misaligned_extensions> ::= <bad_misaligned_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_misaligned_ext_len> ::= <len16>
where <bad_misaligned_rec_len> == uint16(tlen(<bad_misaligned_hs>) + tlen(<bad_misaligned_tail>))
where <bad_misaligned_hs_len> == uint24(tlen(<bad_misaligned_body>))
where <bad_misaligned_ext_len> == uint16(tlen(<bad_misaligned_extensions>) - 2)
<bad_misaligned_tail> ::= <bad_align_tail_bytes>
<ex_bad_misaligned_alert> ::= <Client:bad_misaligned_rec> <state_reply_ch_end>      # 5.1: no time is fixed at which the misalignment must be detected (the key change follows later): the server may go on with its flight, abort with any alert (handshake_failure from a cipher mismatch) or close
# 5.1: a zero-length Handshake fragment (then the ClientHello follows); two alerts in one Alert record; a record of an undefined content type; a plaintext record above 2^14
<bad_zero_hs_rec> ::= <ct_handshake> <rec_version_legacy> b"\x00\x00"
<bad_two_alerts_rec> ::= <ct_alert> <rec_version_legacy> b"\x00\x04" <alert_level_warning> <alert_user_canceled> <alert_level_warning> <alert_close_notify>
<bad_undefined_ct_rec> ::= <bad_undefined_ct> <rec_version_legacy> b"\x00\x04" rb'[\x00-\xff]{4}'
<bad_undefined_ct> ::= b"\x00" | b"\x18" | b"\x19" | b"\xff"
<bad_big_plain_rec> ::= <ct_handshake> <rec_version_legacy> b"\x40\x01" rb'[\x00-\xff]{16}'{1024} rb'[\x00-\xff]'
<alert_record_overflow_rec> ::= <ct_alert> <rec_version_alert> b"\x00\x02" <alert_level_fatal> <alert_record_overflow>
<ex_bad_zero_hs_alert> ::= <Client:bad_zero_hs_rec> <reply_any_alert>
<ex_bad_two_alerts> ::= <Client:bad_two_alerts_rec> <reply_any_alert>
<ex_bad_undefined_ct> ::= <Client:bad_undefined_ct_rec> <reply_unexpected_message>
<ex_bad_big_plain> ::= <Client:bad_big_plain_rec> <reply_record_overflow>

# RFC 7919 3: ECDHE and FFDHE groups MUST be in a single supported_groups extension (a second one breaks the "no extension twice" rule too)
<bad_split_groups_rec> ::= <ct_handshake> <ch_rec_version> <bad_split_groups_rec_len> <bad_split_groups_hs>
<bad_split_groups_rec_len> ::= <len16>
<bad_split_groups_hs> ::= b"\x01" <bad_split_groups_hs_len> <bad_split_groups_body>
<bad_split_groups_hs_len> ::= <len24>
<bad_split_groups_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_split_groups_extensions>
<bad_split_groups_extensions> ::= <bad_split_groups_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519> <ch_ext_supported_groups_ffdhe2048> <ch_ext_key_share_x25519>
<bad_split_groups_ext_len> ::= <len16>
where <bad_split_groups_rec_len> == uint16(tlen(<bad_split_groups_hs>))
where <bad_split_groups_hs_len> == uint24(tlen(<bad_split_groups_body>))
where <bad_split_groups_ext_len> == uint16(tlen(<bad_split_groups_extensions>) - 2)
<ex_bad_split_groups> ::= <Client:bad_split_groups_rec> <state_reply_ch_any>
# RFC 7919 ffdhe8192 (valid values, only here: no extension that makes a server fragment its ServerHello): every reply the spec allows
<bad_ffdhe8192_rec> ::= <ct_handshake> <ch_rec_version> <bad_ffdhe8192_rec_len> <bad_ffdhe8192_hs>
<bad_ffdhe8192_rec_len> ::= <len16>
<bad_ffdhe8192_hs> ::= b"\x01" <bad_ffdhe8192_hs_len> <bad_ffdhe8192_body>
<bad_ffdhe8192_hs_len> ::= <len24>
<bad_ffdhe8192_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ffdhe8192_extensions>
<bad_ffdhe8192_extensions> ::= <bad_ffdhe8192_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_ffdhe8192>
<bad_ffdhe8192_ext_len> ::= <len16>
where <bad_ffdhe8192_rec_len> == uint16(tlen(<bad_ffdhe8192_hs>))
where <bad_ffdhe8192_hs_len> == uint24(tlen(<bad_ffdhe8192_body>))
where <bad_ffdhe8192_ext_len> == uint16(tlen(<bad_ffdhe8192_extensions>) - 2)
<ex_bad_ffdhe8192> ::= <Client:bad_ffdhe8192_rec> <state_reply_ch_any>
# RFC 9846 4.3.8.1: a finite-field public value outside 1 < Y < p - 1: the receiver MUST validate it
<ffdhe_y_one> ::= rb'\x00{255}\x01'
<ffdhe_y_pminus1> ::= rb'[\x00-\xff]{256}' := ffdhe_p_minus_1(0x0100)
<ks_key_ffdhe2048_bad> ::= <ffdhe_y_one> | <ffdhe_y_pminus1>
<ks_entry_ffdhe2048_bad> ::= <named_group_ffdhe2048> <ks_key_len_ffdhe2048> <ks_key_ffdhe2048_bad>
<ch_ext_key_share_ffdhe2048_bad> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ffdhe2048_bad>
where forall <e> in <ch_ext_key_share_ffdhe2048_bad>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ffdhe2048_bad>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<bad_ffdhe_bad_y_rec> ::= <ct_handshake> <ch_rec_version> <bad_ffdhe_bad_y_rec_len> <bad_ffdhe_bad_y_hs>
<bad_ffdhe_bad_y_rec_len> ::= <len16>
<bad_ffdhe_bad_y_hs> ::= b"\x01" <bad_ffdhe_bad_y_hs_len> <bad_ffdhe_bad_y_body>
<bad_ffdhe_bad_y_hs_len> ::= <len24>
<bad_ffdhe_bad_y_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ffdhe_bad_y_extensions>
<bad_ffdhe_bad_y_extensions> ::= <bad_ffdhe_bad_y_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_ffdhe2048> <ch_ext_key_share_ffdhe2048_bad>
<bad_ffdhe_bad_y_ext_len> ::= <len16>
where <bad_ffdhe_bad_y_rec_len> == uint16(tlen(<bad_ffdhe_bad_y_hs>))
where <bad_ffdhe_bad_y_hs_len> == uint24(tlen(<bad_ffdhe_bad_y_body>))
where <bad_ffdhe_bad_y_ext_len> == uint16(tlen(<bad_ffdhe_bad_y_extensions>) - 2)
<ex_bad_ffdhe_bad_y> ::= <Client:bad_ffdhe_bad_y_rec> <state_reply_ch_any>

# ===================== requests that break a mandatory requirement on protected records (RFC 9846 5.2 - 5.4) and on the client flight (4.4 - 4.6) =====================
# 5 / 5.4: a protected change_cipher_spec record, a zero-length Handshake / Alert content, an all-zero inner plaintext: unexpected_message
<ccsp_marker> ::= b"\x01"
<hsempty_marker> ::= b"\x16"
<alempty_marker> ::= b"\x15"
<zeros_marker> ::= b"\x00"
<ccsp_rec> ::= <ct_application_data> <rec_version_legacy> <ccsp_ct>
<ccsp_ct> ::= <ccsp_ct_len> rb'[\x00-\xff]{16}'{q16(<ccsp_ct_len>)} rb'[\x00-\xff]'{r16(<ccsp_ct_len>)} := seal_ccsp_c(<ccsp_inner>)
<ccsp_ct_len> ::= <len16>
<ccsp_inner> ::= <ccsp_marker> := open_ccsp_c(<ccsp_ct>)
<hsempty_rec> ::= <ct_application_data> <rec_version_legacy> <hsempty_ct>
<hsempty_ct> ::= <hsempty_ct_len> rb'[\x00-\xff]{16}'{q16(<hsempty_ct_len>)} rb'[\x00-\xff]'{r16(<hsempty_ct_len>)} := seal_hsempty_c(<hsempty_inner>)
<hsempty_ct_len> ::= <len16>
<hsempty_inner> ::= <hsempty_marker> := open_hsempty_c(<hsempty_ct>)
<alempty_rec> ::= <ct_application_data> <rec_version_legacy> <alempty_ct>
<alempty_ct> ::= <alempty_ct_len> rb'[\x00-\xff]{16}'{q16(<alempty_ct_len>)} rb'[\x00-\xff]'{r16(<alempty_ct_len>)} := seal_alempty_c(<alempty_inner>)
<alempty_ct_len> ::= <len16>
<alempty_inner> ::= <alempty_marker> := open_alempty_c(<alempty_ct>)
<zeros_rec> ::= <ct_application_data> <rec_version_legacy> <zeros_ct>
<zeros_ct> ::= <zeros_ct_len> rb'[\x00-\xff]{16}'{q16(<zeros_ct_len>)} rb'[\x00-\xff]'{r16(<zeros_ct_len>)} := seal_zeros_c(<zeros_inner>)
<zeros_ct_len> ::= <len16>
<zeros_inner> ::= <zeros_marker> := open_zeros_c(<zeros_ct>)
# 5.3: application data under a wrong sequence number: bad_record_mac; 5.2: a record that does not decrypt (random bytes / plaintext application data): bad_record_mac
<apbad_msg> ::= rb'[\x00-\xff]{1,256}'
<apbad_rec> ::= <ct_application_data> <rec_version_legacy> <apbad_ct>
<apbad_ct> ::= <apbad_ct_len> rb'[\x00-\xff]{16}'{q16(<apbad_ct_len>)} rb'[\x00-\xff]'{r16(<apbad_ct_len>)} := seal_apbad_c(<apbad_inner>)
<apbad_ct_len> ::= <len16>
<apbad_inner> ::= <apbad_msg> := open_apbad_c(<apbad_ct>)
<bad_mac_rec> ::= <ct_application_data> <rec_version_legacy> b"\x00\x21" rb'[\x00-\xff]{33}'
<bad_plain_app_rec> ::= <ct_application_data> <rec_version_legacy> b"\x00\x18" rb'[a-z ]{24}'
# 5.2 / 5.4: TLSCiphertext above 2^14 + 256 and TLSInnerPlaintext above 2^14 + 1: record_overflow
<bad_big_cipher_rec> ::= <ct_application_data> <rec_version_legacy> b"\x41\x01" rb'[\x00-\xff]{16}'{1040} rb'[\x00-\xff]'
<bigapp_msg> ::= rb'[\x00-\xff]{16}'{1025} rb'[\x00-\xff]'
<bigapp_rec> ::= <ct_application_data> <rec_version_legacy> <bigapp_ct>
<bigapp_ct> ::= <bigapp_ct_len> rb'[\x00-\xff]{16}'{q16(<bigapp_ct_len>)} rb'[\x00-\xff]'{r16(<bigapp_ct_len>)} := seal_ap_c(<bigapp_inner>)
<bigapp_ct_len> ::= <len16>
<bigapp_inner> ::= <bigapp_msg> := open_ap_c(<bigapp_ct>)
<salert_record_overflow_msg> ::= <alert_level_fatal> <alert_record_overflow>
<salert_record_overflow_rec> ::= <ct_application_data> <rec_version_legacy> <salert_record_overflow_ct>
<salert_record_overflow_ct> ::= <salert_record_overflow_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_record_overflow_ct_len>)} rb'[\x00-\xff]'{r16(<salert_record_overflow_ct_len>)} := seal_al_s(<salert_record_overflow_inner>)
<salert_record_overflow_ct_len> ::= <len16>
<salert_record_overflow_inner> ::= <salert_record_overflow_msg> := open_al_s(<salert_record_overflow_ct>)
where n16(<salert_record_overflow_ct_len>) <= 16640
<salert_bad_record_mac_msg> ::= <alert_level_fatal> <alert_bad_record_mac>
<salert_bad_record_mac_rec> ::= <ct_application_data> <rec_version_legacy> <salert_bad_record_mac_ct>
<salert_bad_record_mac_ct> ::= <salert_bad_record_mac_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_bad_record_mac_ct_len>)} rb'[\x00-\xff]'{r16(<salert_bad_record_mac_ct_len>)} := seal_al_s(<salert_bad_record_mac_inner>)
<salert_bad_record_mac_ct_len> ::= <len16>
<salert_bad_record_mac_inner> ::= <salert_bad_record_mac_msg> := open_al_s(<salert_bad_record_mac_ct>)
where n16(<salert_bad_record_mac_ct_len>) <= 16640
<salert_decrypt_error_msg> ::= <alert_level_fatal> <alert_decrypt_error>
<salert_decrypt_error_rec> ::= <ct_application_data> <rec_version_legacy> <salert_decrypt_error_ct>
<salert_decrypt_error_ct> ::= <salert_decrypt_error_ct_len> rb'[\x00-\xff]{16}'{q16(<salert_decrypt_error_ct_len>)} rb'[\x00-\xff]'{r16(<salert_decrypt_error_ct_len>)} := seal_al_s(<salert_decrypt_error_inner>)
<salert_decrypt_error_ct_len> ::= <len16>
<salert_decrypt_error_inner> ::= <salert_decrypt_error_msg> := open_al_s(<salert_decrypt_error_ct>)
where n16(<salert_decrypt_error_ct_len>) <= 16640
<ex_bad_ccs_prot> ::= <Client:ccsp_rec> <state_late_ch_reply>
<ex_bad_hs_empty> ::= <Client:hsempty_rec> <state_late_ch_reply>
<ex_bad_al_empty> ::= <Client:alempty_rec> <state_late_ch_reply>
<ex_bad_zeros> ::= <Client:zeros_rec> <state_late_ch_reply>
<ex_bad_seq> ::= <Client:apbad_rec> <state_badmac_reply>
<ex_bad_mac> ::= <Client:bad_mac_rec> <state_badmac_reply>
<ex_bad_plain_app> ::= <Client:bad_plain_app_rec> <state_badmac_reply>
<ex_bad_big_cipher> ::= <Client:bad_big_cipher_rec> <state_overflow_reply>
<ex_bad_big_app> ::= <Client:bigapp_rec> <state_overflow_reply>
<state_badmac_reply> ::= <si_continuing> <state_badmac_reply> | <sa_bad_record_mac> <Server:conn_closed>? | <Server:conn_closed>
<state_overflow_reply> ::= <si_continuing> <state_overflow_reply> | <sa_record_overflow> <Server:conn_closed>? | <Server:conn_closed>
<state_decrypt_error_reply> ::= <si_early_continuing> <state_decrypt_error_reply> | <sa_decrypt_error> <Server:conn_closed>? | <Server:conn_closed>
# 4.5.3: a Finished with a wrong verify_data: decrypt_error
<cfin_bad_rec> ::= <ct_application_data> <rec_version_legacy> <cfin_bad_ct>
<cfin_bad_ct> ::= <cfin_bad_ct_len> rb'[\x00-\xff]{16}'{q16(<cfin_bad_ct_len>)} rb'[\x00-\xff]'{r16(<cfin_bad_ct_len>)} := seal_hs_c(<cfin_bad_inner>)
<cfin_bad_ct_len> ::= <len16>
<cfin_bad_inner> ::= <cfin_bad_msg> := open_hs_c(<cfin_bad_ct>)
<cfin_bad_msg> ::= b"\x14" <cfin_bad_hs_len> <cfin_bad_verify_data>
<cfin_bad_hs_len> ::= <len24>
<cfin_bad_verify_data> ::= <verify_data> := bad_finished_verify_data()
where <cfin_bad_hs_len> == uint24(tlen(<cfin_bad_verify_data>))
<ex_cfin_bad> ::= <Client:cfin_bad_rec> <state_decrypt_error_reply>
# 4.5.2: a CertificateVerify with an invalid signature: decrypt_error
<ccv_bad_rec> ::= <ct_application_data> <rec_version_legacy> <ccv_bad_ct>
<ccv_bad_ct> ::= <ccv_bad_ct_len> rb'[\x00-\xff]{16}'{q16(<ccv_bad_ct_len>)} rb'[\x00-\xff]'{r16(<ccv_bad_ct_len>)} := seal_hs_c(<ccv_bad_inner>)
<ccv_bad_ct_len> ::= <len16>
<ccv_bad_inner> ::= <ccv_bad_msg> := open_hs_c(<ccv_bad_ct>)
<ccv_bad_msg> ::= b"\x0f" <ccv_bad_hs_len> <ccv_bad_scheme> <ccv_bad_sig_len> <ccv_bad_sig>
<ccv_bad_hs_len> ::= <len24>
<ccv_bad_scheme> ::= rb'[\x00-\xff]{2}' := client_scheme_bytes()
<ccv_bad_sig_len> ::= <len16>
<ccv_bad_sig> ::= rb'[\x00-\xff]{64}'
where <ccv_bad_hs_len> == uint24(tlen(<ccv_bad_msg>) - 4)
where <ccv_bad_sig_len> == uint16(tlen(<ccv_bad_sig>))
where forall <m> in <ccv_bad_msg>: ccv_scheme_listed(<m>)
<ex_ccv_bad> ::= <Client:ccv_bad_rec> <state_decrypt_error_reply>
# 4.5.2: a CertificateVerify whose scheme is SHA-1 based, not in the CertificateRequest's list or not compatible with the key: the spec makes no reaction mandatory
<ccv_badscheme_rec> ::= <ct_application_data> <rec_version_legacy> <ccv_badscheme_ct>
<ccv_badscheme_ct> ::= <ccv_badscheme_ct_len> rb'[\x00-\xff]{16}'{q16(<ccv_badscheme_ct_len>)} rb'[\x00-\xff]'{r16(<ccv_badscheme_ct_len>)} := seal_hs_c(<ccv_badscheme_inner>)
<ccv_badscheme_ct_len> ::= <len16>
<ccv_badscheme_inner> ::= <ccv_badscheme_msg> := open_hs_c(<ccv_badscheme_ct>)
<ccv_badscheme_msg> ::= b"\x0f" <ccv_bs_hs_len> <ccv_bs_scheme> <ccv_bs_sig_len> <ccv_bs_sig>
<ccv_bs_hs_len> ::= <len24>
<ccv_bs_scheme> ::= <sig_private_use>      # 4.5.2: a scheme the CertificateRequest cannot list (private use)
<ccv_bs_sig_len> ::= <len16>
<ccv_bs_sig> ::= rb'[\x00-\xff]+' := SESS.client_cv_signature()
where <ccv_bs_hs_len> == uint24(tlen(<ccv_badscheme_msg>) - 4)
where <ccv_bs_sig_len> == uint16(tlen(<ccv_bs_sig>))
<ex_ccv_badscheme> ::= <Client:ccv_badscheme_rec> <state_lenient_after_cv>
# 4.5.2 (C111): "SHA-1 MUST NOT be used in CertificateVerify signatures": a CertificateVerify under ecdsa_sha1 (no reaction is mandatory: every reply)
<ccv_sha1_rec> ::= <ct_application_data> <rec_version_legacy> <ccv_sha1_ct>
<ccv_sha1_ct> ::= <ccv_sha1_ct_len> rb'[\x00-\xff]{16}'{q16(<ccv_sha1_ct_len>)} rb'[\x00-\xff]'{r16(<ccv_sha1_ct_len>)} := seal_hs_c(<ccv_sha1_inner>)
<ccv_sha1_ct_len> ::= <len16>
<ccv_sha1_inner> ::= <ccv_sha1_msg> := open_hs_c(<ccv_sha1_ct>)
<ccv_sha1_msg> ::= b"\x0f" <ccv_s1_hs_len> <ccv_s1_scheme> <ccv_s1_sig_len> <ccv_s1_sig>
<ccv_s1_hs_len> ::= <len24>
<ccv_s1_scheme> ::= <sig_ecdsa_sha1>
<ccv_s1_sig_len> ::= <len16>
<ccv_s1_sig> ::= rb'[\x00-\xff]+' := SESS.client_cv_signature()
where <ccv_s1_hs_len> == uint24(tlen(<ccv_sha1_msg>) - 4)
where <ccv_s1_sig_len> == uint16(tlen(<ccv_s1_sig>))
<ex_ccv_sha1> ::= <Client:ccv_sha1_rec> <state_lenient_after_cv>
# 4.5.1: a Certificate whose context differs from the CertificateRequest's; entry extensions the CertificateRequest did not ask for; a status_request that is not a CertificateStatus
<ccert_badctx_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_badctx_ct>
<ccert_badctx_ct> ::= <ccert_badctx_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_badctx_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_badctx_ct_len>)} := seal_hs_c(<ccert_badctx_inner>)
<ccert_badctx_ct_len> ::= <len16>
<ccert_badctx_inner> ::= <ccert_badctx_msg> := open_hs_c(<ccert_badctx_ct>)
<ccert_badctx_msg> ::= b"\x0b" <ccert_badctx_hs_len> <ccert_badctx_ctx_len> <ccert_badctx_ctx> <ccert_badctx_list_len> <ccert_badctx_data_len> <ccert_badctx_data> <ccert_badctx_exts_len>
<ccert_badctx_hs_len> ::= <len24>
<ccert_badctx_ctx_len> ::= b"\x01"
<ccert_badctx_ctx> ::= rb'[\x00-\xff]'
<ccert_badctx_list_len> ::= <len24>
<ccert_badctx_data_len> ::= <len24>
<ccert_badctx_data> ::= rb'[\x00-\xff]+' := client_cert_der()
<ccert_badctx_exts_len> ::= b"\x00\x00"
where <ccert_badctx_hs_len> == uint24(tlen(<ccert_badctx_msg>) - 4)
where <ccert_badctx_list_len> == uint24(tlen(<ccert_badctx_data_len>) + tlen(<ccert_badctx_data>) + 2)
where <ccert_badctx_data_len> == uint24(tlen(<ccert_badctx_data>))
<ccert_badext_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_badext_ct>
<ccert_badext_ct> ::= <ccert_badext_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_badext_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_badext_ct_len>)} := seal_hs_c(<ccert_badext_inner>)
<ccert_badext_ct_len> ::= <len16>
<ccert_badext_inner> ::= <ccert_badext_msg> := open_hs_c(<ccert_badext_ct>)
<ccert_badext_msg> ::= b"\x0b" <ccert_badext_hs_len> <ccert_badext_ctx_len> <ccert_badext_list_len> <ccert_badext_data_len> <ccert_badext_data> <ccert_badext_exts_len> <ccert_badext_exts>
<ccert_badext_hs_len> ::= <len24>
<ccert_badext_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_badext_list_len> ::= <len24>
<ccert_badext_data_len> ::= <len24>
<ccert_badext_data> ::= rb'[\x00-\xff]+' := client_cert_der()
<ccert_badext_exts_len> ::= <len16>
<ccert_badext_exts> ::= b"\x00\x12\x00\x02\x00\x00"
where <ccert_badext_hs_len> == uint24(tlen(<ccert_badext_msg>) - 4)
where <ccert_badext_list_len> == uint24(tlen(<ccert_badext_data_len>) + tlen(<ccert_badext_data>) + 2 + tlen(<ccert_badext_exts>))
where <ccert_badext_data_len> == uint24(tlen(<ccert_badext_data>))
where <ccert_badext_exts_len> == uint16(tlen(<ccert_badext_exts>))
<ccert_badstatus_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_badstatus_ct>
<ccert_badstatus_ct> ::= <ccert_badstatus_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_badstatus_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_badstatus_ct_len>)} := seal_hs_c(<ccert_badstatus_inner>)
<ccert_badstatus_ct_len> ::= <len16>
<ccert_badstatus_inner> ::= <ccert_badstatus_msg> := open_hs_c(<ccert_badstatus_ct>)
<ccert_badstatus_msg> ::= b"\x0b" <ccert_badstatus_hs_len> <ccert_badstatus_ctx_len> <ccert_badstatus_list_len> <ccert_badstatus_data_len> <ccert_badstatus_data> <ccert_badstatus_exts_len> <ccert_badstatus_exts>
<ccert_badstatus_hs_len> ::= <len24>
<ccert_badstatus_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_badstatus_list_len> ::= <len24>
<ccert_badstatus_data_len> ::= <len24>
<ccert_badstatus_data> ::= rb'[\x00-\xff]+' := client_cert_der()
<ccert_badstatus_exts_len> ::= <len16>
<ccert_badstatus_exts> ::= b"\x00\x05\x00\x01\x00"
where <ccert_badstatus_hs_len> == uint24(tlen(<ccert_badstatus_msg>) - 4)
where <ccert_badstatus_list_len> == uint24(tlen(<ccert_badstatus_data_len>) + tlen(<ccert_badstatus_data>) + 2 + tlen(<ccert_badstatus_exts>))
where <ccert_badstatus_data_len> == uint24(tlen(<ccert_badstatus_data>))
where <ccert_badstatus_exts_len> == uint16(tlen(<ccert_badstatus_exts>))
# 4.5.1.2 (C100): the client's end-entity certificate has Key Usage without digitalSignature: the spec makes no reaction mandatory (SHA-1 signed certificates cannot be built: cryptography refuses to sign with SHA-1)
<ccert_badku_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_badku_ct>
<ccert_badku_ct> ::= <ccert_badku_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_badku_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_badku_ct_len>)} := seal_hs_c(<ccert_badku_inner>)
<ccert_badku_ct_len> ::= <len16>
<ccert_badku_inner> ::= <ccert_badku_msg> := open_hs_c(<ccert_badku_ct>)
<ccert_badku_msg> ::= b"\x0b" <ccert_badku_hs_len> <ccert_badku_ctx_len> <ccert_badku_list_len> <ccert_badku_data_len> <ccert_badku_data> <ccert_badku_exts_len>
<ccert_badku_hs_len> ::= <len24>
<ccert_badku_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_badku_list_len> ::= <len24>
<ccert_badku_data_len> ::= <len24>
<ccert_badku_data> ::= rb'[\x00-\xff]+' := client_cert_ku_bad_der()
<ccert_badku_exts_len> ::= b"\x00\x00"
where <ccert_badku_hs_len> == uint24(tlen(<ccert_badku_msg>) - 4)
where <ccert_badku_list_len> == uint24(tlen(<ccert_badku_data_len>) + tlen(<ccert_badku_data>) + 2)
where <ccert_badku_data_len> == uint24(tlen(<ccert_badku_data>))
<ex_cflight_badku> ::= <Client:ccert_badku_rec> <state_lenient_after_cert>      # 4.5.1.3: the receiver may continue (client unauthenticated) or abort (reviewer's decision: any fatal alert or the close)
# 4.5.1.3: a decodable certificate that no trust anchor of the setup validates (C104): the receiver either continues or aborts with a certificate-related alert
<ccert_untrusted_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_untrusted_ct>
<ccert_untrusted_ct> ::= <ccert_untrusted_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_untrusted_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_untrusted_ct_len>)} := seal_hs_c(<ccert_untrusted_inner>)
<ccert_untrusted_ct_len> ::= <len16>
<ccert_untrusted_inner> ::= <ccert_untrusted_msg> := open_hs_c(<ccert_untrusted_ct>)
<ccert_untrusted_msg> ::= b"\x0b" <ccert_untrusted_hs_len> <ccert_untrusted_ctx_len> <ccert_untrusted_list_len> <ccert_untrusted_data_len> <ccert_untrusted_data> <ccert_untrusted_exts_len>
<ccert_untrusted_hs_len> ::= <len24>
<ccert_untrusted_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_untrusted_list_len> ::= <len24>
<ccert_untrusted_data_len> ::= <len24>
<ccert_untrusted_data> ::= rb'[\x00-\xff]+' := client_cert_untrusted_der()
<ccert_untrusted_exts_len> ::= b"\x00\x00"
where <ccert_untrusted_hs_len> == uint24(tlen(<ccert_untrusted_msg>) - 4)
where <ccert_untrusted_list_len> == uint24(tlen(<ccert_untrusted_data_len>) + tlen(<ccert_untrusted_data>) + 2)
where <ccert_untrusted_data_len> == uint24(tlen(<ccert_untrusted_data>))
# 4.5.1.2 (C102): a certificate that is NOT self-signed (issuer != subject: a leaf issued by another name, so no trust-anchor exemption) and signed with SHA-1, which the CertificateRequest does not advertise: the spec makes no reaction mandatory (every reply)
<ccert_sha1_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_sha1_ct>
<ccert_sha1_ct> ::= <ccert_sha1_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_sha1_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_sha1_ct_len>)} := seal_hs_c(<ccert_sha1_inner>)
<ccert_sha1_ct_len> ::= <len16>
<ccert_sha1_inner> ::= <ccert_sha1_msg> := open_hs_c(<ccert_sha1_ct>)
<ccert_sha1_msg> ::= b"\x0b" <ccert_sha1_hs_len> <ccert_sha1_ctx_len> <ccert_sha1_list_len> <ccert_sha1_data_len> <ccert_sha1_data> <ccert_sha1_exts_len>
<ccert_sha1_hs_len> ::= <len24>
<ccert_sha1_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_sha1_list_len> ::= <len24>
<ccert_sha1_data_len> ::= <len24>
<ccert_sha1_data> ::= rb'[\x00-\xff]+' := client_cert_sha1_der()
<ccert_sha1_exts_len> ::= b"\x00\x00"
where <ccert_sha1_hs_len> == uint24(tlen(<ccert_sha1_msg>) - 4)
where <ccert_sha1_list_len> == uint24(tlen(<ccert_sha1_data_len>) + tlen(<ccert_sha1_data>) + 2)
where <ccert_sha1_data_len> == uint24(tlen(<ccert_sha1_data>))
<ex_cflight_sha1> ::= <Client:ccs_flight_rec>? <Client:ccert_sha1_rec> <state_lenient_after_cert>
# 4.5.1.3 (C106): a certificate that needs an MD5-based signature to validate: the receiver that aborts MUST use bad_certificate (6.2: or just close)
# TODO: RFC 9846 4.5.1.3 C106 the breaker proper (a leaf that needs an MD5 signature to be validated: issued by a CA the server trusts, md5WithRSAEncryption) is not sent, nearest nonterminal <ccert_md5_rec>: <ccert_md5_rec> is self-signed
# (issuer == subject, a certificate that needs no MD5 to validate), so it accepts every reply. Reason 6: the trust anchor is the server's own configuration (ec.crt: an ECDSA key, for which no MD5 signature algorithm exists in RFC 5280; the
# RSA certificate is no anchor of the test setup and GnuTLS verifies no client chain without --x509cafile), and the cryptography library refuses to sign with MD5 (the self-signed request re-encodes a signed certificate instead).
<ccert_md5_rec> ::= <ct_application_data> <rec_version_legacy> <ccert_md5_ct>
<ccert_md5_ct> ::= <ccert_md5_ct_len> rb'[\x00-\xff]{16}'{q16(<ccert_md5_ct_len>)} rb'[\x00-\xff]'{r16(<ccert_md5_ct_len>)} := seal_hs_c(<ccert_md5_inner>)
<ccert_md5_ct_len> ::= <len16>
<ccert_md5_inner> ::= <ccert_md5_msg> := open_hs_c(<ccert_md5_ct>)
<ccert_md5_msg> ::= b"\x0b" <ccert_md5_hs_len> <ccert_md5_ctx_len> <ccert_md5_list_len> <ccert_md5_data_len> <ccert_md5_data> <ccert_md5_exts_len>
<ccert_md5_hs_len> ::= <len24>
<ccert_md5_ctx_len> ::= b"\x00"
# (zero-length certificate_request_context: no octets)
<ccert_md5_list_len> ::= <len24>
<ccert_md5_data_len> ::= <len24>
<ccert_md5_data> ::= rb'[\x00-\xff]+' := client_cert_md5_der()
<ccert_md5_exts_len> ::= b"\x00\x00"
where <ccert_md5_hs_len> == uint24(tlen(<ccert_md5_msg>) - 4)
where <ccert_md5_list_len> == uint24(tlen(<ccert_md5_data_len>) + tlen(<ccert_md5_data>) + 2)
where <ccert_md5_data_len> == uint24(tlen(<ccert_md5_data>))
<ex_cflight_md5> ::= <Client:ccs_flight_rec>? <Client:ccert_md5_rec> <state_lenient_after_cert>      # self-signed (a certificate that needs no MD5 to validate): no mandatory reaction, see <ex_cflight_md5_chain>
<ex_cflight_untrusted> ::= <Client:ccs_flight_rec>? <Client:ccert_untrusted_rec> <state_lenient_after_cert>
<ex_cflight_badctx> ::= <Client:ccert_badctx_rec> <state_lenient_after_cert>
<ex_cflight_badext> ::= <Client:ccert_badext_rec> <state_lenient_after_cert>
<ex_cflight_badstatus> ::= <Client:ccert_badstatus_rec> <state_lenient_after_cert>
# 4.5.1: a Certificate message iff the server sent a CertificateRequest: Finished without Certificate after a CertificateRequest; a Certificate without one
<ex_cflight_no_cert> ::= <Client:cfin_rec> <state_no_cert_reply>
# 4.4.2.4 defines certificate_required for a client that sends no Certificate to a server that needs one, 5.x the order rule gives unexpected_message: the spec does not settle which, so both alerts (and the close) are accepted
<state_no_cert_reply> ::= <si_continuing> <state_no_cert_reply> | <sa_unexpected_message> <Server:conn_closed>? | <Server:conn_closed>      # C87 / 4.1: a handshake message in an unexpected order (the Finished where the Certificate is due) MUST be answered with unexpected_message if the server sends an alert: any other description parses as <salert_other_unexpected_message_rec> and fails wrong_alert_description
<ex_cflight_unsolicited_cert> ::= <Client:ccert_empty_rec> <state_late_ch_reply>
<state_unsolicited_cert> ::= <Client:cfin_rec> <state_connected_unvalidated> | <si_early_continuing> <state_unsolicited_cert> | <si_terminal> | <Server:conn_closed>
# 4.5.2: CertificateVerify directly after a non-empty Certificate: Finished without it
<ex_cflight_no_cv> ::= <Client:cfin_rec> <state_late_ch_reply>
# 4.7.3: a KeyUpdate before the client Finished: unexpected_message; 4.6: an EndOfEarlyData without early_data accepted
<ex_key_update_before_finished> ::= <Client:cku_nr_rec> <state_late_ch_reply>
<eoed_msg> ::= b"\x05\x00\x00\x00"
<eoed_rec> ::= <ct_application_data> <rec_version_legacy> <eoed_ct>
<eoed_ct> ::= <eoed_ct_len> rb'[\x00-\xff]{16}'{q16(<eoed_ct_len>)} rb'[\x00-\xff]'{r16(<eoed_ct_len>)} := seal_hs_c(<eoed_inner>)
<eoed_ct_len> ::= <len16>
<eoed_inner> ::= <eoed_msg> := open_hs_c(<eoed_ct>)
# 4.2.10: 0-RTT application data and EndOfEarlyData under the client early traffic key
<early_app_msg> ::= rb'[\x00-\xff]{1,256}'
<early_app_rec> ::= <ct_application_data> <rec_version_legacy> <early_app_ct>
<early_app_ct> ::= <early_app_ct_len> rb'[\x00-\xff]{16}'{q16(<early_app_ct_len>)} rb'[\x00-\xff]'{r16(<early_app_ct_len>)} := seal_eap_c(<early_app_inner>)
<early_app_ct_len> ::= <len16>
<early_app_inner> ::= <early_app_msg> := open_eap_c(<early_app_ct>)
# 4.3.10 (C67): "The PSK used for early data MUST be the first PSK": 0-RTT data protected under the key of the SECOND offered PSK (the ClientHello <bad_xpske_first_rec> offers the configured PSK first, an unknown one second);
# a server that accepted early data with the first PSK cannot decrypt the record and MUST terminate with bad_record_mac (every other reply is accepted: the server may have refused early data)
<early_app2_msg> ::= rb'[\x00-\xff]{1,256}'
<early_app2_rec> ::= <ct_application_data> <rec_version_legacy> <early_app2_ct>
<early_app2_ct> ::= <early_app2_ct_len> rb'[\x00-\xff]{16}'{q16(<early_app2_ct_len>)} rb'[\x00-\xff]'{r16(<early_app2_ct_len>)} := seal_eap2_c(<early_app2_inner>)
<early_app2_ct_len> ::= <len16>
<early_app2_inner> ::= <early_app2_msg> := open_eap2_c(<early_app2_ct>)
<ex_early_second_key> ::= <Client:early_app2_rec> <state_badmac_reply>
<eoed_early_msg> ::= b"\x05\x00\x00\x00"
<eoed_early_rec> ::= <ct_application_data> <rec_version_legacy> <eoed_early_ct>
<eoed_early_ct> ::= <eoed_early_ct_len> rb'[\x00-\xff]{16}'{q16(<eoed_early_ct_len>)} rb'[\x00-\xff]'{r16(<eoed_early_ct_len>)} := seal_eeoed_c(<eoed_early_inner>)
<eoed_early_ct_len> ::= <len16>
<eoed_early_inner> ::= <eoed_early_msg> := open_eeoed_c(<eoed_early_ct>)
<ex_eoed_unsolicited> ::= <Client:eoed_rec> <state_late_ch_reply>
# 4.6.1: "If the server sent an "early_data" extension, the client MUST send an EndOfEarlyData message after receiving the server Finished": the client Finished in its place (no reaction is mandatory: every reply)
<ex_cfin_no_eoed> ::= <Client:cfin_rec> <state_ku_violation_reply>

# D.4 middlebox compatibility mode: a non-empty legacy_session_id; "if the client sends a non-empty session ID, the server MUST send the change_cipher_spec"
<chs_rec> ::= <ct_handshake> <ch_rec_version> <chs_rec_len> <chs_hs>
<chs_rec_len> ::= <len16>
<chs_hs> ::= b"\x01" <chs_hs_len> <chs_body>
<chs_hs_len> ::= <len24>
<chs_body> ::= <ch_legacy_version> <ch_random> <ch_sid_nonempty> <ch_cipher_suites> <ch_compression> <chs_extensions>
<chs_extensions> ::= <chs_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_more>?
<chs_ext_len> ::= <len16>
where <chs_rec_len> == uint16(tlen(<chs_hs>))
where <chs_hs_len> == uint24(tlen(<chs_body>))
where <chs_ext_len> == uint16(tlen(<chs_extensions>) - 2)
# RFC 6066 4: maximum_fragment_length 2^9 (valid): the server splits its handshake messages over records (the Certificate); only with the small x25519 / secp256r1 shares
<ch_ext_mfl_512> ::= <et_max_fragment_length> <ext_len> <mfl_512>
where forall <e> in <ch_ext_mfl_512>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
<mfl512_rec> ::= <ct_handshake> <ch_rec_version> <mfl512_rec_len> <mfl512_hs>
<mfl512_rec_len> ::= <len16>
<mfl512_hs> ::= b"\x01" <mfl512_hs_len> <mfl512_body>
<mfl512_hs_len> ::= <len24>
<mfl512_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <mfl512_extensions>
<mfl512_extensions> ::= <mfl512_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares> <ch_ext_mfl_512>
<mfl512_ext_len> ::= <len16>
where <mfl512_rec_len> == uint16(tlen(<mfl512_hs>))
where <mfl512_hs_len> == uint24(tlen(<mfl512_body>))
where <mfl512_ext_len> == uint16(tlen(<mfl512_extensions>) - 2)
# Appendix E (C171): an SSL 2.0 compatible CLIENT-HELLO MUST NOT be sent (nor used to negotiate TLS 1.3). The spec makes no reaction mandatory: an alert, a close, or silence (the timer expires) are accepted
<ssl2_hello_rec> ::= <ssl2_len> b"\x01" <ssl2_version> <ssl2_specs_len> <ssl2_sid_len> <ssl2_challenge_len> <ssl2_specs> <ssl2_challenge>
<ssl2_len> ::= <len16>
<ssl2_version> ::= b"\x03\x03"
<ssl2_specs_len> ::= <len16>
<ssl2_sid_len> ::= b"\x00\x00"
<ssl2_challenge_len> ::= <len16>
<ssl2_specs> ::= <ssl2_spec>+
<ssl2_spec> ::= b"\x00\x13\x01" | b"\x00\x13\x02" | b"\x00\x13\x03" | b"\x00\x00\xff"        # a TLS cipher suite as three octets (0x00 + the suite)
<ssl2_challenge> ::= rb'[\x00-\xff]{16}'
where <ssl2_len> == uint16(0x8000 + 9 + tlen(<ssl2_specs>) + tlen(<ssl2_challenge>))
where <ssl2_specs_len> == uint16(tlen(<ssl2_specs>))
where <ssl2_challenge_len> == uint16(tlen(<ssl2_challenge>))
<ex_ssl2_hello> ::= <TimerControl:ssl2_timer_start> <Client:ssl2_hello_rec> <Server:alert_plain_rec> <TimerControl:ssl2_timer_cancel> | <TimerControl:ssl2_timer_start> <Client:ssl2_hello_rec> <Server:alert_plain_rec> <Server:conn_closed> <TimerControl:ssl2_timer_cancel> | <TimerControl:ssl2_timer_start> <Client:ssl2_hello_rec> <Server:conn_closed> <TimerControl:ssl2_timer_cancel> | <TimerControl:ssl2_timer_start> <Client:ssl2_hello_rec> <TimerEvent:ssl2_timer_expired>
<ssl2_timer_start> ::= <timer_start>
<ssl2_timer_cancel> ::= <timer_cancel>
<ssl2_timer_expired> ::= <timer_expired>
where all(str(<s>..<timer_timeout>) == TIMER_S for <s> in *<ssl2_timer_start>)
where all(str(<s>..<timer_id>) == '2' for <s> in *<ssl2_timer_start>)
where all(str(<c>..<timer_id>) == '2' for <c> in *<ssl2_timer_cancel>)
where all(str(<e>..<timer_id>) == '2' for <e> in *<ssl2_timer_expired>)
# 5.1: a handshake message MAY be fragmented across records: a valid ClientHello split over two consecutive Handshake records (one client message of two records)
<chsplit_rec> ::= <sp_rec1> <sp_rec2>
<sp_rec1> ::= <ct_handshake> <ch_rec_version> <sp_len1> b"\x01" <sp_hs_len> <sp_part1>
<sp_part1> ::= <ch_legacy_version> <ch_random> <ch_session_id>
<sp_len1> ::= <len16>
<sp_hs_len> ::= <len24>
<sp_rec2> ::= <ct_handshake> <rec_version_legacy> <sp_len2> <sp_part2>
<sp_len2> ::= <len16>
<sp_part2> ::= <ch_cipher_suites> <ch_compression> <ch_extensions>
where <sp_len1> == uint16(4 + tlen(<sp_part1>))
where <sp_len2> == uint16(tlen(<sp_part2>))
where <sp_hs_len> == uint24(tlen(<sp_part1>) + tlen(<sp_part2>))
# 5.1 (C134): handshake messages MUST NOT be interleaved with other record types: a ClientHello split over two Handshake records with a change_cipher_spec or application_data record between the fragments
# (one client message of three records: the server answers only when it has read all of them). The spec makes no reaction mandatory: an alert, a close, or silence (the timer expires)
<bad_interleave_rec> ::= <il_rec1> <il_other> <il_rec3>
<il_rec1> ::= <ct_handshake> <ch_rec_version> <il_len1> b"\x01" <il_hs_len> <il_part1>
<il_part1> ::= <ch_legacy_version> <ch_random> <ch_session_id>
<il_len1> ::= <len16>
<il_hs_len> ::= <len24>
<il_other> ::= b"\x14\x03\x03\x00\x01\x01" | b"\x17\x03\x03\x00\x01\x00"
<il_rec3> ::= <ct_handshake> <rec_version_legacy> <il_len3> <il_part2>
<il_len3> ::= <len16>
<il_part2> ::= <ch_cipher_suites> <ch_compression> <ch_extensions>
where <il_len1> == uint16(4 + tlen(<il_part1>))
where <il_len3> == uint16(tlen(<il_part2>))
where <il_hs_len> == uint24(tlen(<il_part1>) + tlen(<il_part2>))
<ex_interleave_sh> ::= <TimerControl:il_timer_start> <Client:bad_interleave_rec> <Server:sh_rec>      # ends the session: the server's flight is not read (the timer stops with the session)
<ex_interleave_hrr> ::= <TimerControl:il_timer_start> <Client:bad_interleave_rec> <Server:hrr_rec>      # ends the session as well
# TODO: RFC 9846 5.1 C134: after the interleaved ClientHello a ServerHello / HelloRetryRequest does not lead on to <state_wait_ee> / <state_start_hrr> (nearest nonterminal <ex_interleave_sh>): reason 1, measured in turn 3 and 5 (Fandango 1.3.2).
# With the timer (needed because the spec allows silence) a continuation cannot cancel the timer: the rest of the server's flight has already arrived when Fandango would send the cancel, UNEXPECTED_PARTY. Without the timer the exchange
# <Client:bad_interleave_rec> <state_reply_ch_any> accepts every reply but silence: in the turn-5 verify run wolfSSL's silence after it was the violation 'no answer after <bad_interleave_rec>' (the spec makes no reaction mandatory),
# and the same request cannot have both forms: Fandango chooses the exchange before it sees the reply, so a server that answers a ServerHello to the timer form (GnuTLS, wolfSSL) is accepted only if the form ends the session.
<ex_interleave> ::= <TimerControl:il_timer_start> <Client:bad_interleave_rec> <Server:alert_plain_rec> <TimerControl:il_timer_cancel> | <TimerControl:il_timer_start> <Client:bad_interleave_rec> <Server:alert_plain_rec> <Server:conn_closed> <TimerControl:il_timer_cancel> | <TimerControl:il_timer_start> <Client:bad_interleave_rec> <Server:conn_closed> <TimerControl:il_timer_cancel> | <TimerControl:il_timer_start> <Client:bad_interleave_rec> <TimerEvent:il_timer_expired>
<il_timer_start> ::= <timer_start>
<il_timer_cancel> ::= <timer_cancel>
<il_timer_expired> ::= <timer_expired>
where all(str(<s>..<timer_timeout>) == TIMER_S for <s> in *<il_timer_start>)
where all(str(<s>..<timer_id>) == '3' for <s> in *<il_timer_start>)
where all(str(<c>..<timer_id>) == '3' for <c> in *<il_timer_cancel>)
where all(str(<e>..<timer_id>) == '3' for <e> in *<il_timer_expired>)
# RFC 6066 9: alerts 112 and 113 MUST NOT be sent unless an extended hello was received: one sent before any ServerHello
<bad_early_alert_rec> ::= <ct_alert> <rec_version_legacy> b"\x00\x02" <alert_level_fatal> <alert_early_ext>
<alert_early_ext> ::= <alert_unrecognized_name> | <alert_bad_certificate_status_response>
<ex_bad_early_alert> ::= <Client:bad_early_alert_rec> <reply_any_alert>
# 4.3 (C24) / 4.2: extension_data MUST NOT hold data after the extension structure: supported_versions (every TLS 1.3 server parses it) with one octet after the list; decode_error
<ch_ext_supported_versions_trailing> ::= <et_supported_versions> <ext_len> <sv_list_len> <sv_tls13> b"\x00"
where forall <e> in <ch_ext_supported_versions_trailing>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_versions_trailing>: <e>.<sv_list_len> == uint8(2)
<bad_sv_trailing_rec> ::= <ct_handshake> <ch_rec_version> <bad_sv_trailing_rec_len> <bad_sv_trailing_hs>
<bad_sv_trailing_rec_len> ::= <len16>
<bad_sv_trailing_hs> ::= b"\x01" <bad_sv_trailing_hs_len> <bad_sv_trailing_body>
<bad_sv_trailing_hs_len> ::= <len24>
<bad_sv_trailing_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_sv_trailing_extensions>
<bad_sv_trailing_extensions> ::= <bad_sv_trailing_ext_len> <ch_ext_supported_versions_trailing> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_sv_trailing_ext_len> ::= <len16>
where <bad_sv_trailing_rec_len> == uint16(tlen(<bad_sv_trailing_hs>))
where <bad_sv_trailing_hs_len> == uint24(tlen(<bad_sv_trailing_body>))
where <bad_sv_trailing_ext_len> == uint16(tlen(<bad_sv_trailing_extensions>) - 2)
<ex_bad_sv_trailing> ::= <Client:bad_sv_trailing_rec> <reply_decode_error>
# 6 (C153): a ClientHello that cannot be parsed in the core syntax: cipher_suites of odd length (cipher_suites<2..2^16-2> holds 2-octet items): decode_error
<bad_cs_odd> ::= b"\x00\x03\x13\x01\x13"
<bad_cs_odd_rec> ::= <ct_handshake> <ch_rec_version> <bad_cs_odd_rec_len> <bad_cs_odd_hs>
<bad_cs_odd_rec_len> ::= <len16>
<bad_cs_odd_hs> ::= b"\x01" <bad_cs_odd_hs_len> <bad_cs_odd_body>
<bad_cs_odd_hs_len> ::= <len24>
<bad_cs_odd_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <bad_cs_odd> <ch_compression> <bad_cs_odd_extensions>
<bad_cs_odd_extensions> ::= <bad_cs_odd_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_cs_odd_ext_len> ::= <len16>
where <bad_cs_odd_rec_len> == uint16(tlen(<bad_cs_odd_hs>))
where <bad_cs_odd_hs_len> == uint24(tlen(<bad_cs_odd_body>))
where <bad_cs_odd_ext_len> == uint16(tlen(<bad_cs_odd_extensions>) - 2)
<ex_bad_cs_odd> ::= <Client:bad_cs_odd_rec> <reply_decode_error>
# 4.3.1: supported_versions that lists only unknown versions: no TLS version is acceptable
<ch_ext_supported_versions_unknown> ::= <et_supported_versions> <ext_len> <sv_list_len> <sv_grease>
where forall <e> in <ch_ext_supported_versions_unknown>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_versions_unknown>: <e>.<sv_list_len> == uint8(tlen(<e>) - 5)
<bad_sv_unknown_only_rec> ::= <ct_handshake> <ch_rec_version> <bad_sv_unknown_only_rec_len> <bad_sv_unknown_only_hs>
<bad_sv_unknown_only_rec_len> ::= <len16>
<bad_sv_unknown_only_hs> ::= b"\x01" <bad_sv_unknown_only_hs_len> <bad_sv_unknown_only_body>
<bad_sv_unknown_only_hs_len> ::= <len24>
<bad_sv_unknown_only_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_sv_unknown_only_extensions>
<bad_sv_unknown_only_extensions> ::= <bad_sv_unknown_only_ext_len> <ch_ext_supported_versions_unknown> <ch_ext_signature_algorithms> <grp_x25519_secp256r1_both_shares>
<bad_sv_unknown_only_ext_len> ::= <len16>
where <bad_sv_unknown_only_rec_len> == uint16(tlen(<bad_sv_unknown_only_hs>))
where <bad_sv_unknown_only_hs_len> == uint24(tlen(<bad_sv_unknown_only_body>))
where <bad_sv_unknown_only_ext_len> == uint16(tlen(<bad_sv_unknown_only_extensions>) - 2)
<ex_bad_sv_unknown_only> ::= <Client:bad_sv_unknown_only_rec> <reply_any_alert>
# 2: application data MUST NOT be sent before the Finished message (6.2: unexpected_message "for premature Application Data" is no MUST: every reply is accepted, a silent server gets the Finished next)
<ex_app_data_before_finished> ::= <Client:capp_rec> <state_unsolicited_cert>
# RFC 9846 4.3.8.2 / RFC 7748: ECDHE public values that are not valid for their group (not on the curve, legacy_form not 4, an all-zero X25519 value): illegal_parameter
<ks_key_secp256r1_notoncurve> ::= b"\x04" rb'[\x00-\xff]{64}'
<ks_key_secp256r1_badform> ::= rb'[\x00-\x03\x05-\xff]' rb'[\x00-\xff]{64}'
<ks_key_x25519_zero> ::= rb'\x00{32}'
<ks_entry_ecdhe_bad> ::= <named_group_secp256r1> <ks_key_len_secp256r1> <ks_key_secp256r1_notoncurve> | <named_group_secp256r1> <ks_key_len_secp256r1> <ks_key_secp256r1_badform> | <named_group_x25519> <ks_key_len_x25519> <ks_key_x25519_zero>
<ch_ext_key_share_ecdhe_bad> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_ecdhe_bad>
where forall <e> in <ch_ext_key_share_ecdhe_bad>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_ecdhe_bad>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<ch_ext_supported_groups_x25519_secp256r1_any> ::= <et_supported_groups> <ext_len> <sg_list_len> <named_group_x25519> <named_group_secp256r1>
where forall <e> in <ch_ext_supported_groups_x25519_secp256r1_any>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_supported_groups_x25519_secp256r1_any>: <e>.<sg_list_len> == uint16(tlen(<e>) - 6)
<bad_ecdhe_bad_point_rec> ::= <ct_handshake> <ch_rec_version> <bad_ecdhe_bad_point_rec_len> <bad_ecdhe_bad_point_hs>
<bad_ecdhe_bad_point_rec_len> ::= <len16>
<bad_ecdhe_bad_point_hs> ::= b"\x01" <bad_ecdhe_bad_point_hs_len> <bad_ecdhe_bad_point_body>
<bad_ecdhe_bad_point_hs_len> ::= <len24>
<bad_ecdhe_bad_point_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_ecdhe_bad_point_extensions>
<bad_ecdhe_bad_point_extensions> ::= <bad_ecdhe_bad_point_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_x25519_secp256r1_any> <ch_ext_key_share_ecdhe_bad>
<bad_ecdhe_bad_point_ext_len> ::= <len16>
where <bad_ecdhe_bad_point_rec_len> == uint16(tlen(<bad_ecdhe_bad_point_hs>))
where <bad_ecdhe_bad_point_hs_len> == uint24(tlen(<bad_ecdhe_bad_point_body>))
where <bad_ecdhe_bad_point_ext_len> == uint16(tlen(<bad_ecdhe_bad_point_extensions>) - 2)
<ex_bad_ecdhe_bad_point> ::= <Client:bad_ecdhe_bad_point_rec> <state_reply_ch_any>
# 4.2.8.2 / 6 (C154): secp256r1 is the one group every implementation MUST support; with only that group offered, a share that is not a point on the curve (or legacy_form != 4) is "semantically invalid":
# the receiver MUST terminate with illegal_parameter (6.2: the alert is a SHOULD, the close the MUST), so only that alert or the bare close is accepted
<ks_entry_secp256r1_bad> ::= <named_group_secp256r1> <ks_key_len_secp256r1> <ks_key_secp256r1_notoncurve> | <named_group_secp256r1> <ks_key_len_secp256r1> <ks_key_secp256r1_badform>
<ch_ext_key_share_secp256r1_bad> ::= <et_key_share> <ext_len> <ks_list_len> <ks_entry_secp256r1_bad>
where forall <e> in <ch_ext_key_share_secp256r1_bad>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_key_share_secp256r1_bad>: <e>.<ks_list_len> == uint16(tlen(<e>) - 6)
<bad_secp_bad_point_rec> ::= <ct_handshake> <ch_rec_version> <bad_secp_bad_point_rec_len> <bad_secp_bad_point_hs>
<bad_secp_bad_point_rec_len> ::= <len16>
<bad_secp_bad_point_hs> ::= b"\x01" <bad_secp_bad_point_hs_len> <bad_secp_bad_point_body>
<bad_secp_bad_point_hs_len> ::= <len24>
<bad_secp_bad_point_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_secp_bad_point_extensions>
<bad_secp_bad_point_extensions> ::= <bad_secp_bad_point_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_ext_supported_groups_secp256r1> <ch_ext_key_share_secp256r1_bad>
<bad_secp_bad_point_ext_len> ::= <len16>
where <bad_secp_bad_point_rec_len> == uint16(tlen(<bad_secp_bad_point_hs>))
where <bad_secp_bad_point_hs_len> == uint24(tlen(<bad_secp_bad_point_body>))
where <bad_secp_bad_point_ext_len> == uint16(tlen(<bad_secp_bad_point_extensions>) - 2)
<ex_bad_secp_bad_point_alert> ::= <Client:bad_secp_bad_point_rec> <reply_illegal_parameter_sh>

# 4.3.2: "Clients MUST NOT use cookies in their initial ClientHello in subsequent connections": an initial ClientHello with a cookie extension (a Cookie of 1..64 octets; no reaction is mandatory: every reply)
<ch_ext_cookie_initial> ::= <et_cookie> <ext_len> <cic_len> <cic_data>
<cic_len> ::= <len16>
<cic_data> ::= rb'[\x00-\xff]{1,64}'
where forall <e> in <ch_ext_cookie_initial>: <e>.<ext_len> == uint16(tlen(<e>) - 4)
where forall <e> in <ch_ext_cookie_initial>: <e>.<cic_len> == uint16(tlen(<e>) - 6)
<bad_cookie_initial_rec> ::= <ct_handshake> <ch_rec_version> <bad_cookie_initial_rec_len> <bad_cookie_initial_hs>
<bad_cookie_initial_rec_len> ::= <len16>
<bad_cookie_initial_hs> ::= b"\x01" <bad_cookie_initial_hs_len> <bad_cookie_initial_body>
<bad_cookie_initial_hs_len> ::= <len24>
<bad_cookie_initial_body> ::= <ch_legacy_version> <ch_random> <ch_session_id> <ch_cipher_suites> <ch_compression> <bad_cookie_initial_extensions>
<bad_cookie_initial_extensions> ::= <bad_cookie_initial_ext_len> <ch_ext_supported_versions> <ch_ext_signature_algorithms> <ch_groups_and_shares> <ch_ext_cookie_initial>
<bad_cookie_initial_ext_len> ::= <len16>
where <bad_cookie_initial_rec_len> == uint16(tlen(<bad_cookie_initial_hs>))
where <bad_cookie_initial_hs_len> == uint24(tlen(<bad_cookie_initial_body>))
where <bad_cookie_initial_ext_len> == uint16(tlen(<bad_cookie_initial_extensions>) - 2)
<ex_bad_cookie_initial> ::= <Client:bad_cookie_initial_rec> <state_reply_ch_end>      # a ServerHello or HelloRetryRequest ends the session: the second ClientHello would have to copy the cookie extension of the first (which <ch2_ext_item_type> excludes)
