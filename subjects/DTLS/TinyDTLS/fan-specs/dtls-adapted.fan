from fandango.language.symbols import NonTerminal
import os, sys, struct, hmac, hashlib, random, threading, datetime
_DEBUG = bool(os.environ.get("DTLS_DEBUG"))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import ec, x25519, x448
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ed25519, ed448
from cryptography import x509
from cryptography.x509.oid import NameOID

# ======================= TEST SETUP (one block; every value from an environment variable) =======================
PSK_IDENTITY = os.environ.get("DTLS_PSK_IDENTITY", "Client_identity").encode()
PSK_KEY = bytes.fromhex(os.environ.get("DTLS_PSK_KEY", "0102030405060708090a0b0c0d0e0f10"))
SNI_NAMES = [x for x in os.environ.get("DTLS_SNI_NAMES", "localhost,example.com").split(",") if x]
TIMER_S = os.environ.get("DTLS_TIMER_S", "7")
TIMER_S2 = os.environ.get("DTLS_TIMER_S2", str(2 * int(TIMER_S)))
TOLERATED = [x for x in os.environ.get("TOLERATED", "").split(",") if x]

def tolerated(name):
    return name in TOLERATED

# ======================= helpers =======================
def be(v, w):
    return int(v).to_bytes(w, "big")

def n(x):
    return int.from_bytes(bytes(x), "big")

def sh_rest_len(flen):
    par = flen.parent.parent
    sl = n(list(par.find_direct_trees(NonTerminal('<sh_sid_len>')))[0])
    return n(flen) - 38 - sl

def has_reneg_signal(body):
    raw = bytes(body)
    return b"\x00\xff" in raw or b"\xff\x01\x00\x01\x00" in raw

def wrong_identity():  # defined before Session use
    while True:
        v = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789_") for _ in range(random.randint(1, 16))).encode()
        if v != PSK_IDENTITY:
            return v

def minus(x, k):
    return n(x) - k

def sh_ext_count(flen):  # [PFB-DTLS-C2] see README.md
    """1 if the whole ServerHello of fragment length flen has an extensions block after version, random, session_id, cipher suite and compression method, else 0."""  # [PFB-DTLS-C2] see README.md
    head = [c for c in flen.parent.parent.children if c.symbol == NonTerminal("<sh_head>")][0]  # [PFB-DTLS-C2] see README.md
    sl = n([c for c in head.children if c.symbol == NonTerminal("<sh_sid_len>")][0])  # [PFB-DTLS-C2] see README.md
    return 1 if n(flen) > 38 + sl else 0  # [PFB-DTLS-C2] see README.md

def sent_by_client(node):  # [PFB-DTLS-T5] see README.md
    """True if the node lies inside a request of the client."""  # [PFB-DTLS-T5] see README.md
    while node is not None and not str(node.symbol).startswith("<req_"):  # [PFB-DTLS-T5] see README.md
        node = node.parent  # [PFB-DTLS-T5] see README.md
    return node is not None  # [PFB-DTLS-T5] see README.md

def minus3(x, y, k):
    return n(x) - n(y) - k

def sig_rest(pre):
    """Bytes of a ServerKeyExchange signature after its first byte, as the fragment length of the message says (body = 1 + 2 + 1 + point + 2 + 2 + signature). pre: the nonterminal <ske_pre> (handshake header, curve_type, named_curve,
    point length). The grammar bounds the signature by the header, so the message of a first fragment (whose body is cut short) does not run on over the following records."""
    b = bytes(pre)
    if len(b) < 15:
        return 0
    return max(int.from_bytes(b[8:11], "big") - 8 - b[14] - 1, 0)

def ske_sig_ok(x):
    """The signature length field of a ServerKeyExchange agrees with the bytes up to the end of the message (RFC 8422 5.4, RFC 5246 4.7)."""
    r = bytes(x)
    b = r[25:] if (len(r) >= 13 and r[0] == 0x16 and r[1] == 0xfe) else r[12:]
    if len(b) < 8:
        return False
    i = 4 + b[3]
    if len(b) < i + 4:
        return False
    return int.from_bytes(b[i + 2:i + 4], "big") == len(b) - i - 4

def nst_ok(f):
    """RFC 5077 3.2/3.3: a NewSessionTicket is sent exactly if the ServerHello carried the (empty) SessionTicket extension."""
    has = count_nt(f, '<rsp_nst>') > 0
    return has == (0x0023 in S.server_exts and S.server_exts[0x0023] == b"")

def enc_alert_is(x, level, desc):
    """The server's protected alert record decrypts to this level and description."""
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    plain = S.dec_srv(r, 21)
    return plain is not None and plain == bytes([level, desc])

def enc_hs_is(x, typ):
    """The server's protected handshake record decrypts to a handshake message of this type (e.g. 0 = HelloRequest)."""
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    plain = S.dec_srv(r, 22)
    return plain is not None and len(plain) >= 1 and plain[0] == typ

def enc_alert_fatal(x):
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    plain = S.dec_srv(r, 21)
    return plain is not None and len(plain) == 2 and plain[0] == 2

def enc_alert_end(x):
    """A protected alert that ends the connection: fatal (any description) or the closure alert close_notify (RFC 5246 7.2.1, 7.2.2)."""
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    plain = S.dec_srv(r, 21)
    return plain is not None and len(plain) == 2 and (plain[0] == 2 or plain == b"\x01\x00")

def enc_alert_warning(x):
    """A protected warning alert other than close_notify (the connection goes on)."""
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    plain = S.dec_srv(r, 21)
    return plain is not None and len(plain) == 2 and plain[0] == 1 and plain[1] != 0

def client_is_dtls10(x=None):
    return S.ch1.get("version") == b"\xfe\xff"

def half(x):
    return n(x) // 2

def chk(name, x=None):
    """A requirement on a received message that the party class evaluated when it observed the message (True if it was not evaluated)."""
    return S.chk.get(name, True)

def len_ok(x):
    """Record length, handshake length and fragment length of a whole (unfragmented) handshake message agree with its bytes.
    With a record header (type 22, version 0xfe..) the record may hold more messages (RFC 6347 4.2.3: several handshake messages in one record: the later ones
    are parsed without a record header, <rsp_cert_whole_p> ...); the messages of every record must add up to the record length (S.chk CPACK).
    Without a record header (a later message of a record) only the handshake and fragment length are compared."""
    r = bytes(x)
    if not S.chk.get("CPACK", True):
        return False
    if len(r) >= 13 and r[0] == 0x16 and r[1] == 0xfe:
        if len(r) < 25:
            return False
        return (int.from_bytes(r[11:13], "big") >= len(r) - 13 and int.from_bytes(r[22:25], "big") == len(r) - 25
                and int.from_bytes(r[14:17], "big") == len(r) - 25 and r[19:22] == b"\x00\x00\x00")
    if len(r) < 12:
        return False
    return (int.from_bytes(r[1:4], "big") == len(r) - 12 and int.from_bytes(r[9:12], "big") == len(r) - 12 and r[6:9] == b"\x00\x00\x00")

def fin_part(x):
    """(length, fragment_offset, fragment_length) of the handshake fragment in the protected Finished record x of the server, None if it is no protected Finished fragment."""
    p = S.dec_srv(bytes(x), 22)
    if p is None or len(p) < 12 or p[0] != 20:
        return None
    return n(p[1:4]), n(p[6:9]), n(p[9:12])

def fin_ok(x):
    """The whole Finished of the server in one record (RFC 5246 7.4.9: its verify_data is correct, S.server_finished_ok, compared by the party class)."""
    q = fin_part(x)
    return q is not None and q[1] == 0 and q[2] == q[0] and S.server_finished_ok is True

def fin_first_ok(x):
    """The first fragment of a Finished that the server split over several protected records (RFC 6347 4.2.3): offset 0 and shorter than the 12 bytes of verify_data."""
    q = fin_part(x)
    return q is not None and q[0] == 12 and q[1] == 0 and 0 < q[2] < 12

def fin_mid_ok(x):
    """A later fragment of the server's Finished that stops short of its end (RFC 6347 4.2.3): within the 12 bytes of verify_data, after offset 0, ending before byte 12; more fragments must follow (<rsp_fin_enc_last>)."""
    q = fin_part(x)
    if q is None:
        return False
    ln, off, fl = q
    return ln == 12 and off > 0 and fl > 0 and off + fl < 12

def fin_last_ok(x):
    """The fragment that reaches the end of the server's Finished (RFC 6347 4.2.3, C18): together with the earlier fragments it covers all 12 bytes of verify_data (without a gap the party class compared them, S.server_finished_ok,
    RFC 5246 7.4.9). A Finished whose fragments stop short or leave a gap has no such fragment and the flight does not parse (the grammar requires <rsp_fin_enc_last>)."""
    q = fin_part(x)
    if q is None:
        return False
    ln, off, fl = q
    return ln == 12 and off > 0 and fl > 0 and off + fl == 12 and S.server_finished_ok is True

def enc_ccs_ok(x):
    """The server's protected ChangeCipherSpec record decrypts to the value 1 (RFC 5246 7.1)."""
    r = bytes(x)
    if len(r) < 13 or S.keys is None or S.suite not in SUITES:
        return False
    return S.dec_srv(r, 20) == b"\x01"

def cid_rx_n():
    """The length of the connection id in the server's tls12_cid records (RFC 9146 3): the non-empty id the client offered, once the ServerHello answered the extension."""
    return len(S.cid_rx_eff())

def rec_real_is(x, ct):
    """The protected record of the server carries the inner content type ct: for a tls12_cid record (RFC 9146 4) the real_type of the decrypted DTLSInnerPlaintext, for an RFC 6347 record the outer type decides (syntax)."""
    r = bytes(x)
    if len(r) < 13:
        return False
    if r[0] != 25:
        return True
    return S.dec_srv(r, ct) is not None

def count_nt(t, name):
    return len(list(t.find_subtrees(NonTerminal(name))))

def b(x):
    return bytes(x)

# ======================= crypto =======================
# suite: (key exchange, aead kind, key length, tag length, prf hash)
SUITES = {}
def _s(code, kx, kind, klen, tag, h):
    SUITES[code] = (kx, kind, klen, tag, h)
for _c, _k, _l, _t, _h in ((0x00A8, "gcm", 16, 16, "sha256"), (0x00A9, "gcm", 32, 16, "sha384"),
                           (0xC0A4, "ccm", 16, 16, "sha256"), (0xC0A5, "ccm", 32, 16, "sha256"),
                           (0xC0A8, "ccm", 16, 8, "sha256"), (0xC0A9, "ccm", 32, 8, "sha256"),
                           (0xCCAB, "chacha", 32, 16, "sha256")):
    _s(_c, "psk", _k, _l, _t, _h)
for _c, _k, _l, _t, _h in ((0xC02B, "gcm", 16, 16, "sha256"), (0xC02C, "gcm", 32, 16, "sha384"),
                           (0xC0AC, "ccm", 16, 16, "sha256"), (0xC0AD, "ccm", 32, 16, "sha256"),
                           (0xC0AE, "ccm", 16, 8, "sha256"), (0xC0AF, "ccm", 32, 8, "sha256"),
                           (0xCCA9, "chacha", 32, 16, "sha256"),
                           (0xC02F, "gcm", 16, 16, "sha256"), (0xC030, "gcm", 32, 16, "sha384"),
                           (0xCCA8, "chacha", 32, 16, "sha256")):
    _s(_c, "ecdhe", _k, _l, _t, _h)
for _c, _k, _l, _t, _h in ((0xD001, "gcm", 16, 16, "sha256"), (0xD002, "gcm", 32, 16, "sha384"),
                           (0xCCAC, "chacha", 32, 16, "sha256")):
    _s(_c, "ecdhe_psk", _k, _l, _t, _h)

# CBC suites: (code, kx, key length, MAC hash, PRF hash)
for _c, _kx, _l, _m, _h in ((0x008C, "psk", 16, "sha1", "sha256"), (0x008D, "psk", 32, "sha1", "sha256"),
                            (0x00AE, "psk", 16, "sha256", "sha256"), (0x00AF, "psk", 32, "sha384", "sha384"),
                            (0xC009, "ecdhe", 16, "sha1", "sha256"), (0xC00A, "ecdhe", 32, "sha1", "sha256"),
                            (0xC023, "ecdhe", 16, "sha256", "sha256"), (0xC024, "ecdhe", 32, "sha384", "sha384"),
                            (0xC013, "ecdhe", 16, "sha1", "sha256"), (0xC014, "ecdhe", 32, "sha1", "sha256"),
                            (0xC027, "ecdhe", 16, "sha256", "sha256"), (0xC028, "ecdhe", 32, "sha384", "sha384"),
                            (0xC035, "ecdhe_psk", 16, "sha1", "sha256"), (0xC036, "ecdhe_psk", 32, "sha1", "sha256"),
                            (0xC037, "ecdhe_psk", 16, "sha256", "sha256"), (0xC038, "ecdhe_psk", 32, "sha384", "sha384")):
    SUITES[_c] = (_kx, "cbc", _l, _m, _h)
# NULL encryption with a MAC (RFC 5487 / RFC 5489, RFC 6347 4.1.2.2 "Null or Standard Stream Cipher"): the record is the content followed by the MAC
for _c, _kx, _m, _h in ((0x002C, "psk", "sha1", "sha256"), (0x00B0, "psk", "sha256", "sha256"), (0x00B1, "psk", "sha384", "sha384"),
                        (0xC039, "ecdhe_psk", "sha1", "sha256"), (0xC03A, "ecdhe_psk", "sha256", "sha256"), (0xC03B, "ecdhe_psk", "sha384", "sha384"),
                        (0xC006, "ecdhe", "sha1", "sha256"), (0xC010, "ecdhe", "sha1", "sha256")):
    SUITES[_c] = (_kx, "null", 0, _m, _h)

# ARIA suites (RFC 6209): the block cipher ARIA (RFC 5794) comes from the system's libcrypto (OpenSSL 3, EVP ARIA-128/256-GCM / -CBC through ctypes); everything around it (key derivation,
# MAC, padding, nonce, record format) is the party class's own code, as for AES. RFC 6209 3.3: the PRF hash of every ARIA suite is SHA-256 for the 128-bit suites and SHA-384 for the 256-bit suites
# (the HMAC of the CBC suites too, RFC 6209 2); the AEAD suites use the RFC 5288 construction (4-byte implicit and 8-byte explicit nonce part, 16-byte tag).
ARIA_PRF = {0xC048: "sha256", 0xC049: "sha384", 0xC04C: "sha256", 0xC04D: "sha384", 0xC05C: "sha256", 0xC05D: "sha384", 0xC060: "sha256", 0xC061: "sha384",
            0xC064: "sha256", 0xC065: "sha384", 0xC06A: "sha256", 0xC06B: "sha384", 0xC070: "sha256", 0xC071: "sha384"}
ARIA_KX = {0xC048: "ecdhe", 0xC049: "ecdhe", 0xC04C: "ecdhe", 0xC04D: "ecdhe", 0xC05C: "ecdhe", 0xC05D: "ecdhe", 0xC060: "ecdhe", 0xC061: "ecdhe", 0xC064: "psk", 0xC065: "psk", 0xC06A: "psk", 0xC06B: "psk", 0xC070: "ecdhe_psk", 0xC071: "ecdhe_psk"}
ARIA_CBC = (0xC048, 0xC049, 0xC04C, 0xC04D, 0xC064, 0xC065, 0xC070, 0xC071)
ARIA_SUITES = set(ARIA_KX)
for _c, _kx, _l in ((0xC048, "ecdhe", 16), (0xC049, "ecdhe", 32), (0xC04C, "ecdhe", 16), (0xC04D, "ecdhe", 32), (0xC064, "psk", 16), (0xC065, "psk", 32), (0xC070, "ecdhe_psk", 16), (0xC071, "ecdhe_psk", 32)):
    SUITES[_c] = (_kx, "cbc", _l, ARIA_PRF[_c], ARIA_PRF[_c])
for _c, _kx, _l in ((0xC05C, "ecdhe", 16), (0xC05D, "ecdhe", 32), (0xC060, "ecdhe", 16), (0xC061, "ecdhe", 32), (0xC06A, "psk", 16), (0xC06B, "psk", 32)):
    SUITES[_c] = (_kx, "gcm", _l, 16, ARIA_PRF[_c])

_LIBC = []
def _libcrypto():
    if not _LIBC:
        import ctypes, ctypes.util
        lc = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
        vp, ci, cp = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        lc.EVP_get_cipherbyname.restype = vp
        lc.EVP_get_cipherbyname.argtypes = [cp]
        lc.EVP_CIPHER_CTX_new.restype = vp
        lc.EVP_CIPHER_CTX_free.argtypes = [vp]
        lc.EVP_CipherInit_ex.argtypes = [vp, vp, vp, cp, cp, ci]
        lc.EVP_CipherUpdate.argtypes = [vp, vp, ctypes.POINTER(ci), cp, ci]
        lc.EVP_CipherFinal_ex.argtypes = [vp, vp, ctypes.POINTER(ci)]
        lc.EVP_CIPHER_CTX_ctrl.argtypes = [vp, ci, ci, vp]
        lc.EVP_CIPHER_CTX_set_padding.argtypes = [vp, ci]
        _LIBC.append(lc)
    return _LIBC[0]

def _aria_run(mode, key, iv, data, enc, aad=b"", tag=b""):
    """ARIA-<bits>-<mode> of libcrypto: returns (output, tag) for GCM encryption, the output for CBC / GCM decryption; raises ValueError if the GCM tag does not verify."""
    import ctypes
    lc = _libcrypto()
    cipher = lc.EVP_get_cipherbyname(("aria-%d-%s" % (len(key) * 8, mode)).encode())
    ctx = lc.EVP_CIPHER_CTX_new()
    try:
        outl = ctypes.c_int(0)
        buf = ctypes.create_string_buffer(len(data) + 32)
        lc.EVP_CipherInit_ex(ctx, cipher, None, None, None, 1 if enc else 0)
        if mode == "gcm":
            lc.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None)
        else:
            lc.EVP_CIPHER_CTX_set_padding(ctx, 0)
        lc.EVP_CipherInit_ex(ctx, None, None, bytes(key), bytes(iv), 1 if enc else 0)
        if mode == "gcm":
            if not enc:
                tb = ctypes.create_string_buffer(bytes(tag), len(tag))
                lc.EVP_CIPHER_CTX_ctrl(ctx, 0x11, len(tag), ctypes.cast(tb, ctypes.c_void_p))
            lc.EVP_CipherUpdate(ctx, None, ctypes.byref(outl), bytes(aad), len(aad))
        lc.EVP_CipherUpdate(ctx, buf, ctypes.byref(outl), bytes(data), len(data))
        out = buf.raw[:outl.value]
        fin = ctypes.create_string_buffer(32)
        if lc.EVP_CipherFinal_ex(ctx, fin, ctypes.byref(outl)) != 1:
            raise ValueError("ARIA tag")
        out += fin.raw[:outl.value]
        if mode == "gcm" and enc:
            tb = ctypes.create_string_buffer(16)
            lc.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, ctypes.cast(tb, ctypes.c_void_p))
            return out, tb.raw
        return out
    finally:
        lc.EVP_CIPHER_CTX_free(ctx)

class AriaGCM:
    """RFC 6209 4: ARIA-GCM, the interface of cryptography's AESGCM."""
    def __init__(self, key):
        self.key = bytes(key)
    def encrypt(self, nonce, plain, aad):
        out, tag = _aria_run("gcm", self.key, nonce, plain, True, aad)
        return out + tag
    def decrypt(self, nonce, data, aad):
        return _aria_run("gcm", self.key, nonce, data[:-16], False, aad, data[-16:])

class AriaCBC:
    """ARIA-CBC without padding (the record code pads), the interface of Cipher(...).encryptor() / decryptor()."""
    def __init__(self, key, iv, enc):
        self.key, self.iv, self.enc = bytes(key), bytes(iv), enc
        self.data = b""
    def update(self, d):
        self.data += bytes(d)
        return b""
    def finalize(self):
        if len(self.data) % 16:
            raise ValueError("ARIA CBC: not a multiple of the block length")
        return _aria_run("cbc", self.key, self.iv, self.data, self.enc)

def cbc_cipher(suite, key, iv, enc):
    """AES-CBC (cryptography) or ARIA-CBC (libcrypto) cipher object of the suite."""
    if suite in ARIA_SUITES:
        return AriaCBC(key, iv, enc)
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    return c.encryptor() if enc else c.decryptor()

def prf(secret, label, seed, length, h):
    hf = getattr(hashlib, h)
    seed = label + seed
    out = b""
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, hf).digest()
        out += hmac.new(secret, a + seed, hf).digest()
    return out[:length]

CURVES = {23: ec.SECP256R1, 24: ec.SECP384R1, 25: ec.SECP521R1}

def parse_records(data, cidlen=0):
    """Splits a datagram into records: (type, version, epoch, seq, fragment). cidlen: length of the CID that the records of type tls12_cid(25) carry (RFC 9146 4)."""
    out = []
    i = 0
    while i + 13 <= len(data):
        ct = data[i]
        ver = data[i + 1:i + 3]
        ep = int.from_bytes(data[i + 3:i + 5], "big")
        sq = int.from_bytes(data[i + 5:i + 11], "big")
        h = 11 + (cidlen if (ct == 25 and cidlen) else 0)
        ln = int.from_bytes(data[i + h:i + h + 2], "big")
        out.append((ct, ver, ep, sq, data[i + h + 2:i + h + 2 + ln]))
        i += h + 2 + ln
    return out

def parse_ch(body):
    """ClientHello body -> (session_id, cipher suite bytes, {extension type: data})."""
    sl = body[34]
    sid = body[35:35 + sl]
    p = 35 + sl
    cl = body[p]
    p += 1 + cl
    csl = int.from_bytes(body[p:p + 2], "big")
    cs = body[p + 2:p + 2 + csl]
    p += 2 + csl
    p += 1 + body[p]
    exts = {}
    if len(body) >= p + 2:
        el = int.from_bytes(body[p:p + 2], "big")
        q = p + 2
        while q + 4 <= p + 2 + el:
            t = int.from_bytes(body[q:q + 2], "big")
            l = int.from_bytes(body[q + 2:q + 4], "big")
            exts[t] = body[q + 4:q + 4 + l]
            q += 4 + l
    return sid, cs, exts

class Session:
    def __init__(self):
        self.reset()

    def reset(self):
        self.transcript = b""
        self.client_random = b""
        self.server_random = b""
        self.suite = None
        self.send_seq = {}
        self.hs_seq = 0
        self.cookie = b""
        self.session_id = b""
        self.ems = False
        self.ems_offered = False
        self.server_exts = {}
        self.privs = {}
        self.server_ecdh = None
        self.psk_hint = b""
        self.master = None
        self.keys = None
        self.epoch = 0
        self.sent_ccs = False
        self.server_ccs = False
        self.recv_seq = {}
        self.pending = {}
        self.server_finished_ok = None
        self.fin_cov = {}
        self.frags = {}
        self.cfrags = {}
        self.frag_mseq = 0
        self.enc_plain = {}
        self.etm_offered = False
        self.trunc = False
        self.ch1 = {"version": b"\xfe\xfd", "random": b"\x00" * 32, "sid": b"", "cs": b"\x00\xa8", "comp": b"\x00", "ext": b"", "has_ext": True, "recver": b"\xfe\xfd"}  # [PFB-DTLS-C1] see README.md
        self.handshake_done = False
        self.saved_session = None
        self.chk = {}
        self.last_ch_seqs = []
        self.hvr_version = None
        self.sh_count = 0
        self.srv_seq0 = None
        self.offered_types = set()
        self.scsv = False
        self.offered_mfl = None
        self.offered_groups = []
        self.offered_sigalgs = []
        self.offered_srtp = []
        self.offered_srtp_mki = b""
        self.offered_comp = b"\x00"
        self.offered_cct = None
        self.offered_sct = None
        self.cr_seen = False
        self.rpk_key = None
        self.last_real_ct = 0
        self.chain = []
        self.nonces = {}
        self.mfl_neg = None
        self.saved_cvd = b""
        self.saved_svd = b""
        self.secure_reneg = False
        self.cr_types = []
        self.cr_sigalgs = []
        self.cc_sent = None
        self.re_kind = None
        self.cur_ep = 0
        self.re_sid = b""
        self.re_etm = False
        self.re_signal = False
        self.re_ems = False
        self.skipped = {}
        self.cke_mseq = 0
        self.cke_fkey = None
        self.cke_fb = b""
        self.cid_rx = b""
        self.cid_rx_pend = b""
        self.fin_mseq = 0
        self.fin_sent = False
        self.ep_ctx = {}
        self.re_base = 0
        self.ticket = b""
        self.re_sh_sid = b""
        self.re_sh_tk = False
        self.re_nst_seen = False
        self.re_resumed = False
        self.re_active = False
        self.re_cfin = False
        self.re_sfin = False
        self.re_ticket = b""

    # --- sequence numbers (sent) ---
    def cid_tx(self):
        """RFC 9146 3: the connection id the client puts into the records it sends: the non-empty connection_id of a ServerHello that answers a connection_id ClientHello extension (b'' = none, the RFC 6347 format)."""
        if 0x0036 in self.offered_types and 0x0036 in self.server_exts:
            d = self.server_exts[0x0036]
            if len(d) >= 1 and d[0] > 0 and len(d) == 1 + d[0]:
                return bytes(d[1:1 + d[0]])
        return b""

    @staticmethod
    def _cid_aad(ver, epoch, seq, cid, inner_len):
        """RFC 9146 5.3: seq_num_placeholder + tls12_cid + cid_length + tls12_cid + version + epoch + sequence_number + cid + length_of_DTLSInnerPlaintext."""
        return b"\xff" * 8 + b"\x19" + bytes([len(cid)]) + b"\x19" + ver + epoch.to_bytes(2, "big") + seq.to_bytes(6, "big") + cid + inner_len.to_bytes(2, "big")

    def _mk(self, p, body, nocid=False):
        """The record of header p (a plain record: type, version, epoch, seq, length) with the protected fragment body: RFC 6347 format, or the RFC 9146 4 format (outer type tls12_cid, the CID before the length)."""
        cid = self.cid_tx() if (not nocid and int.from_bytes(p[3:5], "big") >= 1) else b""
        if cid:
            return b"\x19" + p[1:11] + cid + len(body).to_bytes(2, "big") + body
        return p[:11] + len(body).to_bytes(2, "big") + body

    def rec_seq(self, epoch):
        return self.send_seq.get(epoch, 0)

    def cur_epoch(self):
        return self.epoch

    # --- transcript ---
    def add_hs(self, msg):
        self.transcript += msg

    # --- observe a sent datagram ---
    def observe_send(self, data):
        for ct, ver, ep, sq, frag in parse_records(data, len(self.cid_tx())):
            if ct == 25 and ep >= 1 and self.cid_tx():
                # RFC 9146 4: the real content type of a tls12_cid record is inside the encryption envelope; the handshake records are remembered by their fragment
                ct = 22 if bytes(frag) in self.enc_plain else 23
            nxt = self.send_seq.get(ep, 0)
            if sq > nxt:
                self.skipped.setdefault(ep, set()).update(range(nxt, sq))
            else:
                self.skipped.get(ep, set()).discard(sq)
            self.send_seq[ep] = max(nxt, sq + 1)
            self.last_sent_seq = (ep, sq)
            self.last_sent_recver = ver
            if ep == 0 and ct == 22 and len(frag) >= 12:
                if frag[0] == 1:
                    if int.from_bytes(frag[6:9], "big") == 0:
                        self.last_ch_seqs = [sq]
                    else:
                        self.last_ch_seqs.append(sq)
                self._client_hs(frag)
            elif ct == 20 and ep == 0:
                self.sent_ccs = True
                self.epoch = 1
                self.derive_keys()
            elif ct == 20 and ep >= 1 and self.re_active:
                # RFC 5246 7.1, RFC 6347 4.1: the ChangeCipherSpec of a renegotiation / resumption handshake (protected under the old epoch) introduces the next epoch for the client's records
                self.sent_ccs = True
                self.derive_next_keys()
                ctx = self.ep_ctx.get(self.re_base + 1)
                if ctx is not None:
                    self.epoch = self.re_base + 1
                    self.keys = ctx[1]
            elif ct == 22 and ep >= 1 and self.keys:
                plain = self.enc_plain.get(bytes(frag))
                if plain is not None and plain[:1] == b"\x14":
                    if self.re_active and ep > self.re_base:
                        self.re_cfin = True
                        self.re_active = not self.re_sfin
                    if not self.fin_sent:
                        # a Finished sent again (retransmitted flight, RFC 6347 4.2.4) keeps verify_data and the transcript
                        self.saved_cvd = plain[12:24]
                        self.fin_mseq = int.from_bytes(plain[4:6], "big")
                        self.add_hs(plain)
                        self.fin_sent = True
                elif plain is not None and plain[:1] == b"\x01":
                    try:
                        self._reneg_sent(plain[12:])
                        self.transcript = bytes(plain)
                    except Exception:
                        import traceback; traceback.print_exc()
                elif plain is not None and plain[:1] == b"\x10" and self.re_active and len(plain) >= 12:
                    # the ClientKeyExchange of a renegotiation handshake
                    mseq = int.from_bytes(plain[4:6], "big")
                    self.hs_seq = max(self.hs_seq, mseq + 1)
                    self.cke_mseq = mseq
                    self.add_hs(plain)
                    self._cke(plain[12:])
                elif plain is not None:
                    self.add_hs(plain)

    def _client_hs(self, frag):
        i = 0
        while i + 12 <= len(frag):
            mt = frag[i]
            ln = int.from_bytes(frag[i + 1:i + 4], "big")
            mseq = int.from_bytes(frag[i + 4:i + 6], "big")
            off = int.from_bytes(frag[i + 6:i + 9], "big")
            fl = int.from_bytes(frag[i + 9:i + 12], "big")
            body = frag[i + 12:i + 12 + fl]
            if mt == 1:
                self.frag_mseq = mseq
            i += 12 + fl
            if off + fl > ln:
                continue
            if mt == 1 and mseq == 0 and self.handshake_done:
                # RFC 6347 4.2.8: a ClientHello at epoch 0 (message_seq 0) while the association exists starts message numbering anew (the old handshake's buffers are dropped)
                self.cfrags = {}
                self.frags = {}
                self.hs_seq = 0
            buf = self.cfrags.get(mseq)
            if buf is None or (buf["ln"] != ln and not buf["done"]):
                # a message of this message_seq that was not completed is replaced by the one that follows (a repeated hello may have another length)
                buf = self.cfrags[mseq] = {"ln": ln, "data": bytearray(ln), "cov": bytearray(ln), "done": False}
            buf["data"][off:off + fl] = body
            buf["cov"][off:off + fl] = b"\x01" * fl
            if not buf["done"] and all(buf["cov"]):
                buf["done"] = True
                # the next message_seq is used once a message is complete: fragments that do not cover the message leave it open (the next hello repeats its message_seq)
                self.hs_seq = max(self.hs_seq, mseq + 1)
                full = bytes(buf["data"])
                if mt == 1:
                    self._client_hello(full)
                # the hash covers each message as if sent as a single fragment (RFC 6347 4.2.6)
                self.add_hs(bytes([mt]) + ln.to_bytes(3, "big") + mseq.to_bytes(2, "big") + b"\x00\x00\x00" + ln.to_bytes(3, "big") + full)
                if mt == 16:
                    self._cke(full)
                    self.cke_mseq = mseq

    def _reneg_sent(self, body):
        """A ClientHello on the established association (renegotiation / resumption, RFC 5746 3.5, RFC 7627 5.3): what it offered."""
        sid, cs, exts = parse_ch(body)
        scsv = any(cs[i:i + 2] == b"\x00\xff" for i in range(0, len(cs) - 1, 2))
        self.re_sid = sid
        self.re_etm = 0x0016 in exts
        self.re_signal = (0xff01 in exts) or scsv
        self.re_ems = 0x0017 in exts
        if scsv and self.secure_reneg:
            kind = "scsv"
        elif 0xff01 not in exts and self.secure_reneg:
            kind = "nosignal"
        elif 0xff01 in exts and self.secure_reneg and exts[0xff01] != b"\x0c" + self.saved_cvd:
            kind = "wrongcvd"
        elif sid and self.cur_suite() not in [cs[i:i + 2] for i in range(0, len(cs) - 1, 2)]:
            kind = "resume_nosuite"
        elif sid and 0x0017 not in exts and self.ems:
            kind = "resume_no_ems"
        elif sid and 0x0000 in exts:
            kind = "resume_sni"
        elif sid and exts.get(0x0023):
            kind = "ticket"
        elif sid:
            kind = "resume"
        else:
            kind = "ok"
        self.re_kind = kind
        self.re_ticket = exts.get(0x0023, b"")
        # the handshake of the renegotiation starts: it has its own transcript, message numbering and random; the keys of the old epoch stay for its records
        self.re_active = True
        self.re_cfin = False
        self.re_sfin = False
        self.re_base = self.epoch
        if self.keys is not None:
            self.ep_ctx.setdefault(self.epoch, self._snap(self.keys))
        self.client_random = body[2:34]
        self.hs_seq = 1
        self.frags = {}
        self.fin_sent = False
        self.server_finished_ok = None
        self.fin_cov = {}
        self.sent_ccs = False
        self.server_ccs = False
        self.cke_fkey = None
        self.ems_offered = self.re_ems
        self.etm_offered = self.re_etm
        self.trunc = 0x0004 in exts
        self.re_sh_sid = b""
        self.re_sh_tk = False
        self.re_nst_seen = False

    def _reneg_sh(self, body):
        """The server's ServerHello of the renegotiation (protected record): checks of RFC 5746 3.5/3.7/4.2, RFC 7627 5.3, RFC 6066 3, RFC 7366 3.1."""
        c = self.chk
        sl = body[34]
        sid = body[35:35 + sl]
        p = 35 + sl + 3
        exts = {}
        if len(body) >= p + 2:
            el = int.from_bytes(body[p:p + 2], "big")
            q = p + 2
            while q + 4 <= p + 2 + el:
                t = int.from_bytes(body[q:q + 2], "big")
                l = int.from_bytes(body[q + 2:q + 4], "big")
                exts[t] = body[q + 4:q + 4 + l]
                q += 4 + l
        resumed = bool(self.re_sid) and sid == self.re_sid
        self.re_sh_sid = sid
        # RFC 5077 3.3 (C88-C91): a NewSessionTicket follows exactly if the ServerHello of this handshake carried the empty session_ticket extension
        self.re_sh_tk = exts.get(0x0023) == b""
        k = self.re_kind
        # the server went on although the ClientHello broke a requirement whose reaction is an abort
        if k == "scsv":
            c["C51"] = False
        if k == "nosignal":
            c["C52"] = False
            c["C47"] = False
        if k == "wrongcvd":
            c["C53"] = False
        if k == "resume_no_ems" and resumed:
            c["C40"] = False
            c["C44"] = False
        # RFC 5246 7.4.1.2: the cipher_suites of a resuming ClientHello include the session's suite; a server that resumes anyway selected a suite that was not offered
        if k == "resume_nosuite" and resumed:
            c["C166"] = False
        # RFC 6066 3 binds a server that implements server_name: the first ServerHello of the session showed it (an empty server_name extension)
        if k == "resume_sni" and resumed and 0x0000 in self.server_exts:
            c["C96"] = False
        # RFC 5746 3.5: the ServerHello's renegotiated_connection is the saved client_verify_data followed by the saved server_verify_data; 4.2: no renegotiation_info in a legacy renegotiation
        if self.secure_reneg:
            ok = 0xff01 in exts and exts[0xff01] == b"\x18" + self.saved_cvd + self.saved_svd
            c["C48"] = ok
            c["C54"] = ok
        else:
            c["C55"] = 0xff01 not in exts
            # RFC 5746 4.4: a server that renegotiates although secure_renegotiation is FALSE and the ClientHello carries renegotiation_info (<ext_reneg_cvd>) went on instead of aborting
            # (a ClientHello without either signal gives no mandatory reaction: every reply is accepted)
            c["C59"] = not self.re_signal
        # RFC 7627 5.3: the session had no extended master secret but the ClientHello offers it: the server MUST NOT resume
        if resumed and not self.ems and self.re_ems:
            c["C39"] = False
        if resumed:
            offered_ems = self.re_ems
            c["C41"] = not offered_ems or 0x0017 in exts
            c["C42"] = self.ems or 0x0017 not in exts
            c["C43"] = (not self.ems) or 0x0017 in exts
            c["C44"] = c.get("C44", True) and ((not self.ems) or 0x0017 in exts)
            c["C95"] = 0x0000 not in exts
            c["C97"] = not any(t in exts for t in (0, 1, 2, 3, 4, 5))
        # RFC 7366 3.1: no downgrade from encrypt-then-MAC (the extension was negotiated in the first handshake and offered again)
        if 0x0016 in self.server_exts and self.re_etm:
            c["C72"] = 0x0016 in exts
        elif 0x0016 in self.server_exts and not self.re_etm:
            c["C72"] = False   # the ClientHello of the renegotiation left encrypt_then_mac out (<ext_etm>?) and the server went on: MAC-then-encrypt after encrypt-then-MAC
        # (the upgrade from MAC-then-encrypt to encrypt-then-MAC is permitted by RFC 7366 3.1: no check)

    def _client_hello(self, body):
        self.client_random = body[2:34]
        sl = body[34]
        self.session_id_sent = body[35:35 + sl]
        p = 35 + sl
        cl = body[p]
        self.cookie_sent = body[p + 1:p + 1 + cl]
        if self.cookie_sent == b"":
            self.transcript = b""
            self.fin_sent = False
        q0 = 34
        sid_end = 35 + sl
        p += 1 + cl
        csl = int.from_bytes(body[p:p + 2], "big")
        cs_start = p
        p += 2 + csl
        cs_end = p
        comp_start = p
        p += 1 + body[p]
        ext = b""
        if len(body) >= p + 2:
            ext = body[p + 2:p + 2 + int.from_bytes(body[p:p + 2], "big")]
        if self.cookie_sent == b"":
            self.ch1 = {"version": body[0:2], "random": body[2:34], "sid": body[35:sid_end], "cs": body[cs_start + 2:cs_end],
                        "comp": body[comp_start + 1:p], "ext": ext, "has_ext": len(body) >= p + 2, "recver": self.last_sent_recver}  # [PFB-DTLS-C1] see README.md
        self.ems_offered = False
        self.etm_offered = False
        self.trunc = False
        self.offered_types = set()
        self.cid_rx_pend = b""
        self.offered_mfl = None
        self.offered_groups = []
        self.offered_sigalgs = []
        self.offered_srtp = []
        self.offered_srtp_mki = b""
        self.offered_cct = None
        self.offered_sct = None
        self.offered_comp = bytes(body[comp_start + 1:p])
        csb = body[cs_start + 2:cs_end]
        self.scsv = any(csb[i:i + 2] == b"\x00\xff" for i in range(0, len(csb) - 1, 2))
        if len(body) >= p + 2:
            el = int.from_bytes(body[p:p + 2], "big")
            q = p + 2
            while q + 4 <= p + 2 + el:
                t = int.from_bytes(body[q:q + 2], "big")
                l = int.from_bytes(body[q + 2:q + 4], "big")
                d = body[q + 4:q + 4 + l]
                self.offered_types.add(t)
                if t == 0x0001 and d:
                    self.offered_mfl = d[0]
                if t == 0x0036 and d and len(d) == 1 + d[0]:
                    self.cid_rx_pend = bytes(d[1:1 + d[0]])
                if t == 0x000a:
                    self.offered_groups = [int.from_bytes(d[i:i + 2], "big") for i in range(2, len(d) - 1, 2)]
                if t == 0x000d:
                    self.offered_sigalgs = [d[i:i + 2] for i in range(2, len(d) - 1, 2)]
                if t == 0x000e:
                    self.offered_srtp = [d[i:i + 2] for i in range(2, 2 + int.from_bytes(d[0:2], "big") - 1, 2)]
                    # RFC 5764 4.1.3: the client's srtp_mki (empty if the extension has none)
                    pl = int.from_bytes(d[0:2], "big")
                    if len(d) > 2 + pl:
                        self.offered_srtp_mki = bytes(d[3 + pl:3 + pl + d[2 + pl]])
                if t == 0x0013 and d:
                    # RFC 7250 4.1: client_certificate_type, CertificateType<1..2^8-1>
                    self.offered_cct = list(d[1:1 + d[0]])
                if t == 0x0014 and d:
                    self.offered_sct = list(d[1:1 + d[0]])
                if t == 0x0017:
                    self.ems_offered = True
                if t == 0x0016:
                    self.etm_offered = True
                if t == 0x0004:
                    self.trunc = True
                q += 4 + l

    def _cke(self, body):
        # keys are derived when ChangeCipherSpec is sent; remember the CKE body
        self.cke_body = body
        self.premaster_ready()

    def premaster_ready(self):
        kx = SUITES[self.suite][0] if self.suite in SUITES else None
        h = SUITES[self.suite][4] if kx else "sha256"
        if kx is None:
            return
        pms = None
        if kx == "psk":
            pms = struct.pack(">H", len(PSK_KEY)) + b"\x00" * len(PSK_KEY) + struct.pack(">H", len(PSK_KEY)) + PSK_KEY
        elif kx in ("ecdhe", "ecdhe_psk"):
            body = self.cke_body
            if kx == "ecdhe_psk":
                il = int.from_bytes(body[0:2], "big")
                point = body[2 + il + 1:]
            else:
                point = body[1:]
            priv = self.privs.get(bytes(point))
            if priv is None or self.server_ecdh is None:
                self.premaster = None
                return
            curve, spub = self.server_ecdh
            if curve == 29:
                shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(spub))
            elif curve == 30:
                shared = priv.exchange(x448.X448PublicKey.from_public_bytes(spub))
            else:
                shared = priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVES[curve](), spub))
            if kx == "ecdhe":
                pms = shared
            else:
                pms = struct.pack(">H", len(shared)) + shared + struct.pack(">H", len(PSK_KEY)) + PSK_KEY
        self.pms = pms
        if self.ems:
            sh = getattr(hashlib, h)(self.transcript).digest()
            self.master = prf(pms, b"extended master secret", sh, 48, h)
        else:
            self.master = prf(pms, b"master secret", self.client_random + self.server_random, 48, h)

    def _calc_keys(self):
        if self.master is None or self.suite not in SUITES:
            return None
        kx, kind, klen, tag, h = SUITES[self.suite]
        if kind in ("cbc", "null"):
            ml = hashlib.new(tag).digest_size
            kb = prf(self.master, b"key expansion", self.server_random + self.client_random, 2 * ml + 2 * klen, h)
            return (kb[2 * ml:2 * ml + klen], kb[2 * ml + klen:], b"", b"", kb[:ml], kb[ml:2 * ml])
        ivlen = 12 if kind == "chacha" else 4
        kb = prf(self.master, b"key expansion", self.server_random + self.client_random, 2 * klen + 2 * ivlen, h)
        return (kb[:klen], kb[klen:2 * klen], kb[2 * klen:2 * klen + ivlen], kb[2 * klen + ivlen:])

    def _snap(self, keys):
        """The cipher state of one epoch: suite, keys and what the record protection reads (encrypt-then-MAC, truncated HMAC): fixed once the keys are derived."""
        return (self.suite, keys, dict(self.server_exts), self.etm_offered, self.trunc)

    def derive_keys(self):
        self.keys = self._calc_keys()
        if self.keys is not None:
            self.ep_ctx[self.epoch] = self._snap(self.keys)

    def derive_next_keys(self):
        """RFC 5246 7.1, RFC 6347 4.1: the keys of the epoch that the ChangeCipherSpec of a renegotiation / resumption handshake introduces (the old epoch's keys stay for its records)."""
        k = self._calc_keys()
        if k is not None:
            self.ep_ctx[self.re_base + 1] = self._snap(k)

    def _with_ctx(self, epoch, fn, *a, **kw):
        ctx = self.ep_ctx.get(epoch)
        if ctx is None:
            return fn(*a, **kw)
        cur = (self.suite, self.keys, self.server_exts, self.etm_offered, self.trunc)
        self.suite, self.keys, self.server_exts, self.etm_offered, self.trunc = ctx
        try:
            return fn(*a, **kw)
        finally:
            self.suite, self.keys, self.server_exts, self.etm_offered, self.trunc = cur

    # --- Finished ---
    def verify_data(self, label):
        if self.master is None:
            return b"\x00" * 12
        h = SUITES[self.suite][4]
        return prf(self.master, label, getattr(hashlib, h)(self.transcript).digest(), 12, h)

    def bad_verify_data(self):
        good = self.client_verify_data()
        return bytes([good[0] ^ 0xFF]) + good[1:]

    def client_verify_data(self):
        return self.verify_data(b"client finished")

    # --- AEAD ---
    def _aead(self, key, iv, kind, tag, epoch_seq, ct, plain, aad_len_plain):
        pass

    def _inner(self, ct, plain):
        """RFC 9146 4: DTLSInnerPlaintext = content + real_type + zeros (the total stays within 2^14, C33)."""
        pad = random.choice([0, 0, 0, 1, 5])
        if len(plain) + 1 + pad > 2 ** 14:
            pad = 0
        return plain + bytes([ct]) + b"\x00" * pad

    def encrypt(self, ct, ver, epoch, seq, plain, *a, **kw):
        return self._with_ctx(epoch, self._encrypt, ct, ver, epoch, seq, plain, *a, **kw)

    def _encrypt(self, ct, ver, epoch, seq, plain, corrupt=False, kind=None, explicit=None, nocid=False):
        corruption = kind
        kx, kind, klen, tag, h = SUITES[self.suite]
        ckey, skey, civ, siv = self.keys[:4]
        key, iv = ckey, civ
        cid = b"" if nocid or epoch < 1 else self.cid_tx()
        if kind == "cbc":
            return self._cbc_enc(ct, ver, epoch, seq, plain, corruption, cid)
        if kind == "null":
            es = epoch.to_bytes(2, "big") + seq.to_bytes(6, "big")
            if cid:
                plain = self._inner(ct, plain)
            mac = self._mac(self.keys[4], tag, es, ct, ver, plain, cid=cid)
            if corruption == "mac":
                mac = bytes([mac[0] ^ 0x01]) + mac[1:]
            return plain + mac
        es = epoch.to_bytes(2, "big") + seq.to_bytes(6, "big")
        if cid:
            plain = self._inner(ct, plain)
            aad = self._cid_aad(ver, epoch, seq, cid, len(plain))
        else:
            aad = es + bytes([ct]) + ver + len(plain).to_bytes(2, "big")
        if kind == "chacha":
            nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(es, "big")).to_bytes(12, "big")
            body = ChaCha20Poly1305(key).encrypt(nonce, plain, aad)
            return body
        if explicit is not None:
            es = explicit
        nonce = iv + es
        if kind == "gcm":
            body = (AriaGCM(key) if self.suite in ARIA_SUITES else AESGCM(key)).encrypt(nonce, plain, aad)
        else:
            body = AESCCM(key, tag_length=tag).encrypt(nonce, plain, aad)
        return es + body

    def decrypt(self, ct, ver, epoch, seq, frag, cid=b""):
        return self._with_ctx(epoch, self._decrypt_cid, ct, ver, epoch, seq, frag, cid)

    def _decrypt_cid(self, ct, ver, epoch, seq, frag, cid=b""):
        """The plaintext fragment of a protected record, None if the MAC / tag / padding fails. cid: the record is a tls12_cid record (RFC 9146) with this CID: the result is the content of the
        DTLSInnerPlaintext (S.last_real_ct = its real_type) and the MAC / additional data include the CID, cid_length and length_of_DTLSInnerPlaintext (RFC 9146 5)."""
        plain = self._decrypt(ct, ver, epoch, seq, frag, cid)
        if plain is None or not cid:
            return plain
        # RFC 9146 4: the real type is the last non-zero byte of the DTLSInnerPlaintext; its length stays within 2^14 (C33)
        stripped = plain.rstrip(b"\x00")
        if not stripped or len(plain) > 2 ** 14:
            return None
        self.last_real_ct = stripped[-1]
        return stripped[:-1]

    def _decrypt(self, ct, ver, epoch, seq, frag, cid=b""):
        kx, kind, klen, tag, h = SUITES[self.suite]
        ckey, skey, civ, siv = self.keys[:4]
        key, iv = skey, siv
        es = epoch.to_bytes(2, "big") + seq.to_bytes(6, "big")
        if kind == "cbc":
            return self._cbc_dec(ct, ver, epoch, seq, frag, cid)
        if kind == "null":
            ml = self._trunc(hashlib.new(tag).digest_size)
            plain, mac = frag[:len(frag) - ml], frag[len(frag) - ml:]
            if len(frag) < ml or mac != self._mac(self.keys[5], tag, es, ct, ver, plain, cid=cid):
                return None
            return plain
        try:
            if kind == "chacha":
                nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(es, "big")).to_bytes(12, "big")
                aad = self._cid_aad(ver, epoch, seq, cid, len(frag) - 16) if cid else es + bytes([ct]) + ver + (len(frag) - 16).to_bytes(2, "big")
                return ChaCha20Poly1305(key).decrypt(nonce, frag, aad)
            nonce = iv + frag[:8]
            aad = self._cid_aad(ver, epoch, seq, cid, len(frag) - 8 - tag) if cid else es + bytes([ct]) + ver + (len(frag) - 8 - tag).to_bytes(2, "big")
            if kind == "gcm":
                return (AriaGCM(key) if self.suite in ARIA_SUITES else AESGCM(key)).decrypt(nonce, frag[8:], aad)
            return AESCCM(key, tag_length=tag).decrypt(nonce, frag[8:], aad)
        except Exception:
            return None

    # --- CBC record protection (RFC 5246 6.2.3.2, RFC 7366 encrypt-then-MAC, RFC 6066 truncated HMAC) ---
    def _trunc(self, maclen):
        return 10 if (self.trunc and 4 in self.server_exts) else maclen

    def _etm(self):
        return self.etm_offered and 0x16 in self.server_exts

    def _mac(self, key, mh, es, ct, ver, data, full_len=False, cid=b""):
        if cid:
            # RFC 9146 5.1 / 5.2: the MAC input of a tls12_cid record
            head = b"\xff" * 8 + b"\x19" + bytes([len(cid)]) + b"\x19" + ver + es + cid
        else:
            head = es + bytes([ct]) + ver
        full = hmac.new(key, head + len(data).to_bytes(2, "big") + data, getattr(hashlib, mh)).digest()
        return full if full_len else full[:self._trunc(len(full))]

    def _pad(self, data, bad=False, long=False):
        """RFC 5246 6.2.3.2: padding bytes equal padding_length; `bad`: one padding byte differs from padding_length; `long`: a valid padding longer than the minimum (up to 255, a multiple of the block length more)."""
        padlen = (16 - (len(data) + 1) % 16) % 16
        if long:
            padlen += 16 * random.randint(1, (255 - padlen) // 16)
        if bad and padlen == 0:
            padlen = 16
        pad = bytearray([padlen]) * (padlen + 1)
        if bad:
            pad[0] ^= 0x01
        return data + bytes(pad)

    def _cbc_enc(self, ct, ver, epoch, seq, plain, kind=None, cid=b""):
        """kind: None (valid), 'mac' (wrong MAC), 'pad' (valid MAC, a wrong padding byte), 'unaligned' (ciphertext not a multiple of the block length), 'fullmac' (untruncated MAC although truncated_hmac was negotiated)."""
        kx, k_, klen, mh, h = SUITES[self.suite]
        key, cmac = self.keys[0], self.keys[4]
        es = epoch.to_bytes(2, "big") + seq.to_bytes(6, "big")
        iv = os.urandom(16)
        enc = cbc_cipher(self.suite, key, iv, True)
        full = kind == "fullmac"
        if cid:
            plain = self._inner(ct, plain)
        if self._etm():
            data = self._pad(plain, kind == "pad", kind == "longpad")
            body = iv + enc.update(data) + enc.finalize()
            if kind == "unaligned":
                body += b"\x00"
            mac = self._mac(cmac, mh, es, ct, ver, body, full, cid)
            if kind == "mac":
                mac = bytes([mac[0] ^ 0x01]) + mac[1:]
            return body + mac
        mac = self._mac(cmac, mh, es, ct, ver, plain, full, cid)
        if kind == "mac":
            mac = bytes([mac[0] ^ 0x01]) + mac[1:]
        data = self._pad(plain + mac, kind == "pad", kind == "longpad")
        out = iv + enc.update(data) + enc.finalize()
        if kind == "unaligned":
            out += b"\x00"
        return out

    @staticmethod
    def _unpad(data):
        # RFC 5246 6.2.3.2: padding_length + 1 fits the plaintext and every padding byte equals padding_length
        if not data:
            return None
        pl = data[-1]
        if pl + 1 > len(data) or any(b != pl for b in data[len(data) - 1 - pl:-1]):
            return None
        return data[:len(data) - 1 - pl]

    def _cbc_dec(self, ct, ver, epoch, seq, frag, cid=b""):
        kx, kind, klen, mh, h = SUITES[self.suite]
        key, smac = self.keys[1], self.keys[5]
        es = epoch.to_bytes(2, "big") + seq.to_bytes(6, "big")
        try:
            ml = self._trunc(hashlib.new(mh).digest_size)
            if self._etm():
                body, mac = frag[:-ml], frag[-ml:]
                if mac != self._mac(smac, mh, es, ct, ver, body, cid=cid):
                    return None
                dec = cbc_cipher(self.suite, key, body[:16], False)
                data = dec.update(body[16:]) + dec.finalize()
                return self._unpad(data)
            dec = cbc_cipher(self.suite, key, frag[:16], False)
            data = dec.update(frag[16:]) + dec.finalize()
            data = self._unpad(data)
            if data is None:
                return None
            plain, mac = data[:-ml], data[-ml:]
            if mac != self._mac(smac, mh, es, ct, ver, plain, cid=cid):
                return None
            return plain
        except Exception:
            return None

    # --- observe a received datagram ---
    def observe_recv(self, data):
        for ct, ver, ep, sq, frag in parse_records(data, len(self.cid_rx_eff())):
            cid_pre = None
            if ct == 25 and ep >= 1 and self.cid_rx_eff() and self.keys is not None and self.suite in SUITES:
                # RFC 9146 4: a tls12_cid record of the server: the real content type is inside the protected fragment
                cid_pre = self.decrypt(25, ver, ep, sq, frag, self.cid_rx_eff())
                ct = self.last_real_ct if cid_pre is not None else 23
            self.recv_seq[ep] = sq
            self.cur_ep = ep
            # RFC 5246 6.2.1-6.2.3: record lengths of the server's records
            if ep == 0 and len(frag) > 2 ** 14:
                self.chk["C148"] = False
            if ep >= 1 and len(frag) > 2 ** 14 + 2048:
                self.chk["C151"] = False
            if len(frag) > 2 ** 14 + 1024 and ep == 0:
                self.chk["C150"] = False
            if len(frag) == 0 and ct in (20, 21, 22):
                self.chk["C149"] = False
            # RFC 6066 4: after max_fragment_length was negotiated no fragment of the server exceeds the negotiated size
            if self.mfl_neg is not None and ep == 0 and self.sh_count > 0 and len(frag) > self.mfl_neg and ct != 20:
                self.chk["C100"] = False
            # RFC 6066 9: the extension alerts are not sent unless the client sent an extended hello
            if ep == 0 and ct == 21 and len(frag) == 2 and frag[1] in (110, 111, 112, 113, 114) and not self.ch1.get("ext"):
                self.chk["C111"] = False
            # RFC 5288 3: nonce_explicit is distinct per record under one key (checked on the server's AEAD records)
            if ep >= 1 and self.suite in SUITES and SUITES[self.suite][1] in ("gcm", "ccm") and len(frag) >= 8:
                key = (ep, bytes(frag[:8]))
                if key in self.nonces and self.nonces[key] != sq:
                    self.chk["C138"] = False
                self.nonces[key] = sq
            if ep == 0:
                # RFC 6347 4.2.1: after the first ServerHello the record sequence numbers of the server increment normally
                if self.sh_count > 0 and self.srv_seq0 is not None and sq <= self.srv_seq0:
                    self.chk["C16"] = False
                self.srv_seq0 = sq
            if ep == 0 and ct == 22:
                self._server_hs(frag, sq)
            if ep == 0 and ct == 20 and any(not b["done"] for b in self.frags.values()):
                # RFC 6347 4.2.3: the fragments of every handshake message of the flight (here the NewSessionTicket included) jointly cover the whole message
                self.chk["C18"] = False
            elif ep >= 1 and self.keys is not None and (ct in (22, 21, 23) or (ct == 20 and self.re_active)):
                plain = cid_pre if cid_pre is not None else self.decrypt(ct, ver, ep, sq, frag)
                if plain is None and ep >= 1:
                    # a protected record of the server whose MAC / AEAD tag / padding does not verify
                    self.chk["REC"] = False
                if plain is not None:
                    # RFC 5246 6.2.1: the decrypted fragment of the server's protected records is not over 2^14 (C148), and not over the negotiated fragment size (C100)
                    if len(plain) > 2 ** 14:
                        self.chk["C148"] = False
                    if self.mfl_neg is not None and len(plain) > self.mfl_neg:
                        self.chk["C100"] = False
                if _DEBUG and self.re_kind is not None:
                    print("DTLS-DEBUG recv ct=%d ep=%d sq=%d plain=%s re_kind=%s active=%s" % (ct, ep, sq, None if plain is None else plain[:40].hex(), self.re_kind, self.re_active), file=sys.stderr, flush=True)
                if ct == 22 and plain is not None and len(plain) >= 12 and plain[0] == 2 and self.re_kind is not None:
                    try:
                        self._reneg_sh(plain[12:])
                    except Exception:
                        import traceback; traceback.print_exc()
                if ct == 22 and plain is not None and self.re_active and plain[:1] != b"\x14" and ep == self.re_base:
                    # the server's flight of the renegotiation (ServerHello ... ServerHelloDone, NewSessionTicket), protected under the old epoch: the same processing as the flight of a first handshake
                    try:
                        self._server_hs(plain, sq)
                    except Exception:
                        import traceback; traceback.print_exc()
                if ct == 20 and self.re_active and plain == b"\x01" and any(not b["done"] for b in self.frags.values()):
                    # RFC 6347 4.2.3 (C18): the fragments of every handshake message of the server's flight in the protected records of a renegotiation jointly cover the whole message (checked at its ChangeCipherSpec)
                    self.chk["C18"] = False
                if ct == 22 and plain is not None and len(plain) >= 12 and plain[0] == 20 and int.from_bytes(plain[6:9], "big") + int.from_bytes(plain[9:12], "big") > int.from_bytes(plain[1:4], "big"):
                    # RFC 6347 4.2.3: the fragment of the protected Finished stays within the message
                    self.chk["C18"] = False
                if ct == 20 and self.re_active and plain == b"\x01":
                    # the server's ChangeCipherSpec (old epoch): its Finished is under the new keys. A ChangeCipherSpec before the client's flight means the server accepts the resumption: with a presented
                    # ticket its ServerHello.session_id equals the ClientHello's (RFC 5077 3.4)
                    self.server_ccs = True
                    self.chk["NSTRE"] = (self.re_nst_seen == self.re_sh_tk)
                    self.derive_next_keys()
                    if self.re_kind == "ticket" and not self.sent_ccs:
                        self.chk["C92"] = (self.re_sh_sid == self.re_sid)
                    if not self.sent_ccs:
                        self.re_resumed = True
                if ct == 22 and plain is not None and len(plain) >= 12 and plain[0] == 20 and (self.re_kind is None or (self.re_active and ep == self.re_base + 1)):
                    # RFC 6347 4.2.3: the Finished (12 bytes of verify_data) may arrive in several protected records, each with its own fragment_offset / fragment_length (Mbed TLS splits it after a large NewSessionTicket);
                    # the byte map self.fin_cov holds the bytes seen so far, the verify_data is compared once all 12 bytes are there (fin_first_ok / fin_last_ok read the result for the record that completes it)
                    f_ln, f_off, f_fl = n(plain[1:4]), n(plain[6:9]), n(plain[9:12])
                    got = None
                    if _DEBUG and 0 < f_fl < 12:
                        print("DTLS-DEBUG finished fragment off=%d fl=%d" % (f_off, f_fl), file=sys.stderr, flush=True)
                    if f_ln == 12 and f_fl > 0 and f_off + f_fl <= 12 and len(plain) >= 12 + f_fl:
                        for k in range(f_fl):
                            self.fin_cov[f_off + k] = plain[12 + k]
                        if len(self.fin_cov) == 12:
                            got = bytes(self.fin_cov[k] for k in range(12))
                    else:
                        got = b""
                    if got is not None:
                        exp = self.verify_data(b"server finished")
                        if _DEBUG:
                            print("DTLS-DEBUG server finished ep=%d got=%s exp=%s master=%s tr=%s re_active=%s" % (ep, got.hex(), exp.hex(), None if self.master is None else self.master[:6].hex(), hashlib.sha256(self.transcript).hexdigest()[:12], self.re_active), file=sys.stderr, flush=True)
                        self.server_finished_ok = (got == exp)
                        self.saved_svd = got
                    self.handshake_done = True
                    if self.re_active and got is not None:
                        self.add_hs(plain if got == b"" else plain[:6] + b"\x00\x00\x00" + plain[1:4] + got)
                        self.re_sfin = True
                        self.re_active = not self.re_cfin

    def _server_hs(self, frag, sq=0):
        i = 0
        while i + 12 <= len(frag):
            mt = frag[i]
            ln = int.from_bytes(frag[i + 1:i + 4], "big")
            mseq = int.from_bytes(frag[i + 4:i + 6], "big")
            off = int.from_bytes(frag[i + 6:i + 9], "big")
            fl = int.from_bytes(frag[i + 9:i + 12], "big")
            body = frag[i + 12:i + 12 + fl]
            if i + 12 + fl > len(frag):
                self.chk["CPACK"] = False
            i += 12 + fl
            if off + fl > ln:
                # RFC 6347 4.2.3: a fragment must stay within the message
                if _DEBUG:
                    print("DTLS-DEBUG C18 off+fl>ln mt=%d ln=%d off=%d fl=%d" % (mt, ln, off, fl), file=sys.stderr, flush=True)
                self.chk["C18"] = False
                continue
            if mt == 0:
                # RFC 5246 7.4.1.1: a HelloRequest is no part of the flight that is being reassembled (its message_seq may coincide with a message of the flight)
                continue
            if mt == 3 and off == 0 and fl == ln:
                self.cookie = body[3:3 + body[2]]
                self.hvr_version = body[0:2]
                # RFC 6347 4.2.1: the HelloVerifyRequest carries the record sequence number of the ClientHello it answers
                self.chk["C14"] = sq in self.last_ch_seqs or tolerated("record_seq_own")  # [PFB-DTLS-T1] see README.md
                self.transcript = b""
                continue
            buf = self.frags.setdefault(mseq, {"mt": mt, "ln": ln, "data": bytearray(ln), "cov": bytearray(ln), "done": False, "sq0": sq})
            buf["data"][off:off + fl] = body
            buf["cov"][off:off + fl] = b"\x01" * fl
            if not buf["done"] and all(buf["cov"]):
                buf["done"] = True
                # the record sequence number of a message that came in several records is that of the first record received (RFC 6347 4.2.1 C15 names the record of the initial ServerHello)
                self._server_msg(mt, ln, mseq, bytes(buf["data"]), buf["sq0"])
                # a new association (reset) drops the buffers; the completed message stays known, so that a duplicate fragment of it is no new, incomplete message
                self.frags.setdefault(mseq, buf)
        # RFC 6347 4.2.3: the handshake messages of a record (headers and fragments) fill the record exactly
        if i != len(frag):
            self.chk["CPACK"] = False

    _NEW_ASSOC_KEEP = ("send_seq", "ch1", "cookie", "last_ch_seqs", "last_sent_recver", "last_sent_seq", "hvr_version", "client_random", "session_id_sent", "cookie_sent",
                       "ems_offered", "etm_offered", "trunc", "offered_types", "offered_mfl", "offered_groups", "offered_sigalgs", "offered_srtp", "offered_srtp_mki",
                       "offered_comp", "offered_cct", "offered_sct", "scsv", "transcript", "hs_seq", "cfrags", "skipped", "cid_rx_pend")

    def new_assoc(self):
        """RFC 6347 4.2.8: the server answers a ClientHello at epoch 0 (sent while the association exists) with a new handshake: the handshake state (keys, epoch, master secret, flight buffers) starts over,
        what the new ClientHello offered and the record numbers of the client stay."""
        keep = {k: getattr(self, k) for k in self._NEW_ASSOC_KEEP if hasattr(self, k)}
        self.reset()
        for k, v in keep.items():
            setattr(self, k, v)

    def _server_msg(self, mt, ln, mseq, body, sq=0):
        if mt == 2 and self.handshake_done and (self.re_kind is None or self.cur_ep == 0):
            # a ServerHello in a plaintext record (epoch 0) while the association exists is the answer to a ClientHello at epoch 0 (a new association), also after a renegotiation the server ignored
            self.new_assoc()
        # RFC 6347 4.2.3: the fragments of each message of the flight together cover the whole message (checked when the flight ends with the ServerHelloDone)
        if mt == 14 and any((not b["done"]) and k < mseq for k, b in self.frags.items()):
            if _DEBUG:
                print("DTLS-DEBUG C18 at SHD frags=%s" % ({k: (b["mt"], b["ln"], b["done"], bytes(b["cov"]).count(1)) for k, b in self.frags.items()},), file=sys.stderr, flush=True)
            self.chk["C18"] = False
        # RFC 5246 7.4.1.1: HelloRequest is not part of the handshake hashes
        if mt != 0:
            self.add_hs(bytes([mt]) + ln.to_bytes(3, "big") + mseq.to_bytes(2, "big") + b"\x00\x00\x00" + ln.to_bytes(3, "big") + body)
        try:
            if mt == 2:
                self.cr_seen = False
                self.rpk_key = None
            if mt == 13:
                self.cr_seen = True
                nt = body[0]
                self.cr_types = list(body[1:1 + nt])
                q = 1 + nt
                sl = int.from_bytes(body[q:q + 2], "big")
                self.cr_sigalgs = [bytes(body[q + 2 + i:q + 4 + i]) for i in range(0, sl - 1, 2)]
            elif mt == 14:
                # RFC 7250 4.2: client_certificate_type is in the ServerHello exactly if the server requests a client certificate (once the ServerHello shows the support)
                cct = self.server_exts.get(0x0013)
                sct = self.server_exts.get(0x0014)
                self.chk["C80"] = cct is None or self.cr_seen
                self.chk["C81"] = cct is None or self.cr_seen
                shown = cct is not None or sct is not None
                self.chk["C78"] = not (self.offered_cct is not None and shown and self.cr_seen) or cct is not None
            elif mt == 22:
                # RFC 6066 8: CertificateStatus only if both ClientHello and ServerHello carried status_request (the ServerHello's with empty data)
                ok = 0x0005 in self.offered_types and self.server_exts.get(0x0005) == b""
                self.chk["C109"] = ok
                self.chk["C110"] = ok
            if mt == 2:
                self._server_hello(body)
                self._check_sh(body, sq)
            elif mt == 11:
                self._cert(body)
            elif mt == 12:
                self._ske(body)
            elif mt == 4 and len(body) >= 6:
                # RFC 5077 3.3: ticket_lifetime_hint (4 bytes), ticket<0..2^16-1>: the ticket a later ClientHello presents (RFC 5077 3.4)
                tl = int.from_bytes(body[4:6], "big")
                self.ticket = bytes(body[6:6 + tl])
                if self.re_active:
                    self.re_nst_seen = True
        except Exception:
            import traceback; traceback.print_exc()

    def _server_hello(self, body):
        self.cid_rx = self.cid_rx_pend
        self.server_random = body[2:34]
        sl = body[34]
        self.session_id = body[35:35 + sl]
        p = 35 + sl
        self.suite = int.from_bytes(body[p:p + 2], "big")
        p += 3
        self.server_exts = {}
        self.server_ext_list = []
        if len(body) >= p + 2:
            el = int.from_bytes(body[p:p + 2], "big")
            q = p + 2
            while q + 4 <= p + 2 + el:
                t = int.from_bytes(body[q:q + 2], "big")
                l = int.from_bytes(body[q + 2:q + 4], "big")
                self.server_exts[t] = body[q + 4:q + 4 + l]
                self.server_ext_list.append(t)
                q += 4 + l
        self.ems = 0x0017 in self.server_exts and self.ems_offered
        self.secure_reneg = 0xff01 in self.server_exts
        m = self.server_exts.get(0x0001)
        self.mfl_neg = (1 << (8 + m[0])) if m and 1 <= m[0] <= 4 else None

    def _check_sh(self, body, sq):
        """The requirements on the ServerHello that depend on what the client offered (RFC 5246 7.4.1.4, RFC 5746, RFC 7627, RFC 7366, RFC 6066, RFC 7301, RFC 5764, RFC 8422)."""
        c = self.chk
        types = self.server_ext_list
        ex = self.server_exts
        c["C13"] = self.hvr_version is None or self.hvr_version == body[0:2] or tolerated("hvr_version_10")
        # the first ServerHello after the ClientHello carries the record sequence number of that ClientHello
        if self.sh_count == 0:
            c["C15"] = sq in self.last_ch_seqs or tolerated("record_seq_own")  # [PFB-DTLS-T1] see README.md
        self.sh_count += 1
        c["C36"] = True  # [PFB-DTLS-C3] see README.md
        # RFC 5246 7.4.1.3: the selected compression method is one the ClientHello offered. Only checked after a ClientHello that conforms to 7.4.1.2 (its list holds null):
        # the spec makes no reaction mandatory for a list without null (<req_ch_init_no_null_comp>), so every reply is accepted then.
        sl_ = body[34]
        c["C65c"] = 0 not in self.offered_comp or (len(body) > 37 + sl_ and bytes([body[37 + sl_]]) in [bytes([b]) for b in self.offered_comp])
        c["C37"] = self.ems_offered or 0x0017 not in ex
        # RFC 5746 3.6/4.3: a server that was told by SCSV or the extension answers with an empty renegotiation_info
        c["C50"] = not (self.scsv or 0xff01 in self.offered_types) or 0xff01 in ex or tolerated("renegotiation_info_unsupported")  # [PFB-DTLS-T2] see README.md
        c["C172"] = all(t in self.offered_types or (t == 0xff01 and self.scsv) for t in types)
        c["C173"] = len(types) == len(set(types))
        kind = SUITES.get(self.suite, (None, "?"))[1]
        c["C70"] = not (0x0016 in ex and kind != "cbc")
        c["C99"] = 0x0001 not in ex or (self.offered_mfl in (1, 2, 3, 4) and ex[0x0001][:1] == bytes([self.offered_mfl]))  # [PFB-DTLS-C3] see README.md
        c["C62"] = 0x000e not in ex or (len(ex[0x000e]) >= 5 and ex[0x000e][2:4] in self.offered_srtp)
        # RFC 5764 4.1.3: the server's srtp_mki matches the client's value or is empty (a nonzero different value makes the client abort)
        c["C64"] = 0x000e not in ex or (len(ex[0x000e]) >= 5 and (ex[0x000e][4] == 0 or bytes(ex[0x000e][5:5 + ex[0x000e][4]]) == self.offered_srtp_mki))
        # RFC 7250 4.2: the chosen type is one of the types the ClientHello listed (one value)
        c["C79"] = ((0x0013 not in ex or (len(ex[0x0013]) == 1 and self.offered_cct is not None and ex[0x0013][0] in self.offered_cct))
                     and (0x0014 not in ex or (len(ex[0x0014]) == 1 and self.offered_sct is not None and ex[0x0014][0] in self.offered_sct)))
        c["C122"] = 0x000b not in ex or 0 in ex[0x000b][1:]
        c["C94"] = 0x0000 not in ex or ex[0x0000] == b""
        c["C84"] = 0x0010 not in ex or (len(ex[0x0010]) >= 4 and int.from_bytes(ex[0x0010][0:2], "big") == len(ex[0x0010]) - 2
                                          and ex[0x0010][2] == len(ex[0x0010]) - 3)

    def _ske(self, body):
        kx = SUITES.get(self.suite, (None,))[0] or ARIA_KX.get(self.suite)
        c = self.chk
        try:
            if kx == "ecdhe_psk":
                hl = int.from_bytes(body[0:2], "big")
                self.psk_hint = body[2:2 + hl]
                body = body[2 + hl:]
            elif kx == "psk":
                hl = int.from_bytes(body[0:2], "big")
                self.psk_hint = body[2:2 + hl]
                return
            if kx in ("ecdhe", "ecdhe_psk") and body[0] == 3:
                curve = int.from_bytes(body[1:3], "big")
                pl = body[3]
                self.server_ecdh = (curve, body[4:4 + pl])
                # RFC 8422 4: the server respects the client's choice of curves
                point = body[4:4 + pl]
                pt_ok = True
                try:
                    if curve == 29:
                        pt_ok = len(point) == 32
                    elif curve == 30:
                        pt_ok = len(point) == 56
                    elif curve in CURVES:
                        # RFC 8422 5.11: the point is on the curve (from_encoded_point validates the curve equation); RFC 8422 5.1.2: uncompressed format (0x04) as the client offered
                        ec.EllipticCurvePublicKey.from_encoded_point(CURVES[curve](), bytes(point))
                        pt_ok = point[:1] == b"\x04"
                    else:
                        pt_ok = False
                except Exception:
                    pt_ok = False
                c["C130"] = pt_ok
                c["C120"] = ((not self.offered_groups) or curve in self.offered_groups) and pt_ok
                if kx == "ecdhe":
                    p = 4 + pl
                    sa = body[p:p + 2]
                    sig = body[p + 4:p + 4 + int.from_bytes(body[p + 2:p + 4], "big")]
                    c["C185"] = (not self.offered_sigalgs) or sa in self.offered_sigalgs
                    c["C129"] = sa[1] not in (7, 8) or sa[0] == 8
                    self._verify_ske(body[:p], sa, sig, c)
        except Exception:
            import traceback; traceback.print_exc()

    def _verify_ske(self, params, sa, sig, c):
        """RFC 8422 2.1/2.2/5.4: the ECDHE parameters are signed with the key of the server's end-entity certificate."""
        if not self.chain and self.rpk_key is None:
            return
        key = self.rpk_key if self.rpk_key is not None else self.chain[0].public_key()
        data = self.client_random + self.server_random + params
        h = {2: hashes.SHA1, 3: hashes.SHA224, 4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}.get(sa[0])
        ok = False
        try:
            if isinstance(key, ec.EllipticCurvePublicKey) and sa[1] == 3 and h:
                key.verify(sig, data, ec.ECDSA(h()))
                ok = True
            elif isinstance(key, rsa.RSAPublicKey) and sa[1] == 1 and h:
                key.verify(sig, data, padding.PKCS1v15(), h())
                ok = True
            elif isinstance(key, rsa.RSAPublicKey) and sa[0] == 8 and sa[1] in (4, 5, 6, 9, 10, 11):
                hh = {4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}.get(sa[1], hashes.SHA256)()
                key.verify(sig, data, padding.PSS(padding.MGF1(hh), hh.digest_size), hh)
                ok = True
            elif isinstance(key, ed25519.Ed25519PublicKey) and sa == b"\x08\x07":
                key.verify(sig, data)
                ok = True
            elif isinstance(key, ed448.Ed448PublicKey) and sa == b"\x08\x08":
                key.verify(sig, data)
                ok = True
        except Exception:
            ok = False
        c["C112"] = ok
        # RFC 8422 5.4 / RFC 5246 7.4.3: the hash/signature pair fits the key type of the end-entity certificate
        c["C186"] = ((isinstance(key, ec.EllipticCurvePublicKey) and sa[1] == 3) or (isinstance(key, rsa.RSAPublicKey) and (sa[1] == 1 or sa[0] == 8))
                      or (isinstance(key, ed25519.Ed25519PublicKey) and sa == b"\x08\x07") or (isinstance(key, ed448.Ed448PublicKey) and sa == b"\x08\x08"))
        if isinstance(key, ed25519.Ed25519PublicKey):
            c["C127"] = sa == b"\x08\x07"
        elif isinstance(key, ed448.Ed448PublicKey):
            c["C127"] = sa == b"\x08\x08"

    def _cert(self, body):
        """RFC 5246 7.4.2, RFC 8422 2/5.3: the certificate chain of the server."""
        c = self.chk
        total = int.from_bytes(body[0:3], "big")
        q = 3
        ders = []
        while q + 3 <= 3 + total:
            l = int.from_bytes(body[q:q + 3], "big")
            ders.append(body[q + 3:q + 3 + l])
            q += 3 + l
        if self.server_exts.get(0x0014) == b"\x02":
            # RFC 7250 3 / 4.2: raw public keys were chosen for the server: the certificate_list holds one DER SubjectPublicKeyInfo
            ok = len(ders) == 1 and total == len(body) - 3 and len(ders[0]) > 0
            try:
                key = serialization.load_der_public_key(ders[0])
                ok = ok and key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == ders[0]
                self.rpk_key = key
            except Exception:
                ok = False
            c["C73"] = ok
            c["C82"] = ok
            # RFC 8422 5.3: an EC raw public key uses a curve the client listed in its supported_groups
            if ok and isinstance(self.rpk_key, ec.EllipticCurvePublicKey) and self.offered_groups:
                nm = {"secp256r1": 23, "secp384r1": 24, "secp521r1": 25}.get(self.rpk_key.curve.name)
                c["C126"] = nm in self.offered_groups
            if ok:
                ecdsa_suites = {0xC02B, 0xC02C, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF, 0xCCA9, 0xC009, 0xC00A, 0xC023, 0xC024, 0xC006, 0xC048, 0xC049, 0xC05C, 0xC05D}
                rsa_suites = {0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC014, 0xC027, 0xC028, 0xC010}
                if self.suite in ecdsa_suites:
                    c["C179"] = isinstance(self.rpk_key, (ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))
                elif self.suite in rsa_suites:
                    c["C179"] = isinstance(self.rpk_key, rsa.RSAPublicKey)
            return
        try:
            certs = [x509.load_der_x509_certificate(d) for d in ders]
        except Exception:
            c["C182"] = False
            return
        self.chain = certs
        if not certs:
            return
        c["C182"] = all(x.version == x509.Version.v3 for x in certs)
        leaf = certs[0]
        # RFC 5246 7.4.2: the sender's certificate comes first: the list is not in reverse order (the first certificate is not the issuer of a later one, unless self-signed)
        c["C180"] = True
        if len(certs) > 1:
            try:
                certs[1].verify_directly_issued_by(leaf)
                try:
                    leaf.verify_directly_issued_by(certs[1])
                except Exception:
                    c["C180"] = False
            except Exception:
                pass
        # RFC 5246 7.4.2: with a signature_algorithms extension all certificates are signed with a listed hash/signature pair
        pairs = {"1.2.840.10045.4.3.2": b"\x04\x03", "1.2.840.10045.4.3.3": b"\x05\x03", "1.2.840.10045.4.3.4": b"\x06\x03",
                 "1.2.840.10045.4.1": b"\x02\x03", "1.2.840.10045.4.3.1": b"\x03\x03",
                 "1.2.840.113549.1.1.11": b"\x04\x01", "1.2.840.113549.1.1.12": b"\x05\x01", "1.2.840.113549.1.1.13": b"\x06\x01",
                 "1.2.840.113549.1.1.5": b"\x02\x01", "1.2.840.113549.1.1.14": b"\x03\x01", "1.2.840.113549.1.1.4": b"\x01\x01",
                 "1.3.101.112": b"\x08\x07", "1.3.101.113": b"\x08\x08"}
        ok184 = True
        if self.offered_sigalgs:
            for x in certs:
                pr = pairs.get(x.signature_algorithm_oid.dotted_string)
                if pr is None:
                    if x.signature_algorithm_oid.dotted_string == "1.2.840.113549.1.1.10":   # RSASSA-PSS
                        pr = [b"\x08\x04", b"\x08\x05", b"\x08\x06", b"\x08\x09", b"\x08\x0a", b"\x08\x0b"]
                    else:
                        ok184 = False
                        continue
                if isinstance(pr, list):
                    if not any(q in self.offered_sigalgs for q in pr):
                        ok184 = False
                elif pr not in self.offered_sigalgs:
                    ok184 = False
        c["C184"] = ok184
        okc = True
        for i in range(1, len(certs)):
            try:
                certs[i - 1].verify_directly_issued_by(certs[i])
            except Exception:
                okc = False
        c["C181"] = okc
        key = leaf.public_key()
        ecdsa_suites = {0xC02B, 0xC02C, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF, 0xCCA9, 0xC009, 0xC00A, 0xC023, 0xC024, 0xC006, 0xC048, 0xC049, 0xC05C, 0xC05D}
        rsa_suites = {0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC014, 0xC027, 0xC028, 0xC010}
        if self.suite in ecdsa_suites:
            c["C179"] = isinstance(key, (ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))
        elif self.suite in rsa_suites:
            ok = isinstance(key, rsa.RSAPublicKey)
            try:
                ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
                ok = ok and ku.digital_signature
            except Exception:
                pass
            c["C179"] = ok
        if isinstance(key, ec.EllipticCurvePublicKey) and self.offered_groups:
            nm = {"secp256r1": 23, "secp384r1": 24, "secp521r1": 25}.get(key.curve.name)
            c["C126"] = nm in self.offered_groups

    # --- recording / recalling: the second ClientHello repeats the first one (RFC 6347 4.2.1) ---
    def c1_version(self):
        return self.ch1["version"]

    def c1_recver(self):
        return self.ch1.get("recver", b"\xfe\xfd")

    def reneg_cvd(self):
        """RFC 5746 3.5: the saved client verify_data of the previous handshake (empty in a legacy renegotiation, RFC 5746 4.2)."""
        return self.saved_cvd if self.secure_reneg else b""

    def reneg_cvd_wrong(self):
        good = self.saved_cvd or bytes(12)
        return bytes([good[0] ^ 0xFF]) + good[1:]

    def cur_suite(self):
        return int(self.suite or 0).to_bytes(2, "big")

    def cur_sid(self):
        return self.session_id

    def ticket_val(self):
        """RFC 5077 3.4: the ticket of the last NewSessionTicket (empty if the server sent none)."""
        return self.ticket

    # --- client certificate (RFC 5246 7.4.6, 7.4.8) ---
    def cc_pick(self, mode="ok"):
        """(key kind, hash code) of the client certificate: `ok` = signed with a pair of CertificateRequest.supported_signature_algorithms and a key type of certificate_types,
        `bad_sig` = signed with a pair that is not in the list, `bad_type` = a key type that is not in certificate_types."""
        types, sigs = self.cr_types, self.cr_sigalgs
        caps = [(k, h) for k in ("ec", "rsa") for h in (4, 5, 6, 2)]
        sig_of = {"ec": 3, "rsa": 1}
        type_ok = {"ec": (not types) or 64 in types, "rsa": (not types) or 1 in types}
        def pr(k, h):
            return bytes([h, sig_of[k]])
        if mode == "bad_type":
            for k in ("ec", "rsa"):
                if not type_ok[k]:
                    return k, 4
        elif mode == "bad_sig":
            for k, h in caps:
                if type_ok[k] and pr(k, h) not in sigs:
                    return k, h
        for p in sigs:
            for k, h in caps:
                if pr(k, h) == p and type_ok[k]:
                    return k, h
        return ("ec" if type_ok["ec"] else "rsa"), 4

    def _cc_key(self, kind):
        if kind not in _CC_KEYS:
            _CC_KEYS[kind] = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(65537, 2048)
        return _CC_KEYS[kind]

    def client_cert_der(self, mode="ok"):
        k, h = self.cc_pick(mode)
        self.cc_sent = (k, h)
        if self.server_exts.get(0x0013) == b"\x02":
            # RFC 7250 3: the server chose RawPublicKey for the client: the DER SubjectPublicKeyInfo of the client's key
            return self._cc_key(k).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if (k, h) not in _CC_CERTS:
            key = self._cc_key(k)
            hh = {2: hashes.SHA1, 4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}[h]()
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dtls-test-client")])
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1000 + h)
                    .not_valid_before(datetime.datetime(2025, 1, 1)).not_valid_after(datetime.datetime(2045, 1, 1)).sign(key, hh))
            _CC_CERTS[(k, h)] = cert.public_bytes(serialization.Encoding.DER)
        return _CC_CERTS[(k, h)]

    def cv_pair(self, mode="ok"):
        """SignatureAndHashAlgorithm of the CertificateVerify: ok = a pair of the CertificateRequest list that fits the key; bad = a pair whose signature algorithm is not the key's."""
        k, h = self.cc_sent or self.cc_pick("ok")
        mine = 3 if k == "ec" else 1
        if mode == "bad":
            return bytes([4, 1 if mine == 3 else 3])
        if mode == "nolist":
            # a pair that fits the key but is not in CertificateRequest.supported_signature_algorithms (RFC 5246 7.4.8)
            for hh in (2, 4, 5, 6, 3, 1):
                if bytes([hh, mine]) not in [bytes(q) for q in self.cr_sigalgs]:
                    return bytes([hh, mine])
            return bytes([0, mine])
        for p in self.cr_sigalgs:
            if p[1] == mine and p[0] in (2, 4, 5, 6):
                return bytes(p)
        return bytes([h, mine])

    def cv_sig(self, mode="ok"):
        k, h = self.cc_sent or self.cc_pick("ok")
        pair = self.cv_pair(mode)
        hh = {2: hashes.SHA1, 4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512, 3: hashes.SHA224}.get(pair[0], hashes.SHA256)()
        key = self._cc_key(k)
        if k == "ec":
            return key.sign(self.transcript, ec.ECDSA(hh))
        return key.sign(self.transcript, padding.PKCS1v15(), hh)

    def c1_sid(self):
        return self.ch1["sid"]

    def c1_random(self):
        return self.ch1["random"]

    def c1_cs(self):
        return self.ch1["cs"]

    def c1_comp(self):
        return self.ch1["comp"]

    def c1_ext(self):
        return self.ch1["ext"]

    def c1_ext_block(self):  # [PFB-DTLS-C1] see README.md
        """Extensions block of the first ClientHello as sent: length and extensions, or nothing if it had no extensions block."""  # [PFB-DTLS-C1] see README.md
        if not self.ch1["has_ext"]:  # [PFB-DTLS-C1] see README.md
            return b""  # [PFB-DTLS-C1] see README.md
        return len(self.ch1["ext"]).to_bytes(2, "big") + self.ch1["ext"]  # [PFB-DTLS-C1] see README.md

    def c2_body(self):
        c = self.ch1
        return (c["version"] + c["random"] + bytes([len(c["sid"])]) + c["sid"] + bytes([len(self.cookie)]) + self.cookie + len(c["cs"]).to_bytes(2, "big") + c["cs"]
                + bytes([len(c["comp"])]) + c["comp"] + self.c1_ext_block())  # [PFB-DTLS-C1] see README.md

    def c2_total(self):
        return len(self.c2_body())

    def c2_off(self, which, ov=0):
        return 0 if which == 1 else max(0, self.c2_total() // 2 - ov)

    def c2_part_over(self):
        """Second fragment whose fragment_length reaches 8 bytes beyond the end of the message (RFC 6347 4.2.3)."""
        body = self.c2_body()
        return body[len(body) // 2:] + b"\x00" * 8

    def c2_part(self, which, ov=0):
        body = self.c2_body()
        k = len(body) // 2
        return body[:k] if which == 1 else body[max(0, k - ov):]

    def bad_point(self):
        """An invalid ECDH public value for the selected curve: random coordinates off the curve (NIST curves) or the all-zero x25519 value (RFC 8422 5.11)."""
        n_ = self.point_len()
        if n_ in (32, 56):
            return b"\x00" * n_
        return b"\x04" + os.urandom(n_ - 1)

    def point_len(self):
        curve = self.server_ecdh[0] if self.server_ecdh else 23
        return {23: 65, 24: 97, 25: 133, 29: 32, 30: 56}.get(curve, 65)

    def enc_rec(self, tree):
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES:
            return p
        ct, ver = p[0], p[1:3]
        ep = int.from_bytes(p[3:5], "big")
        sq = int.from_bytes(p[5:11], "big")
        body = self.encrypt(ct, ver, ep, sq, p[13:])
        if ct == 22:
            self.enc_plain[body] = p[13:]
        return self._mk(p, body)

    def mfl_junk(self):
        """RFC 6066 4 (C100): plaintext of the application_data record <req_appdata_mfl_over>: one byte longer than the negotiated max_fragment_length, or an ordinary 16-byte record if none was negotiated."""
        # a record of 4097 bytes takes ~3.3 s to generate (4300 nodes of the converter result, measured in dev run 2): longer than the 4 s timer allows with other load, so only the lengths up to 2048 are exceeded
        n = (self.mfl_neg + 1) if (self.mfl_neg and self.mfl_neg <= 2048) else 16
        return "A" * n

    def enc_rec_nocid(self, tree):
        """A protected record in the RFC 6347 format (its own content type, no CID) although the association uses a CID (RFC 9146 3: it is invalid)."""
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES:
            return p
        ct, ver = p[0], p[1:3]
        ep = int.from_bytes(p[3:5], "big")
        sq = int.from_bytes(p[5:11], "big")
        body = self.encrypt(ct, ver, ep, sq, p[13:], nocid=True)
        return self._mk(p, body, nocid=True)

    def enc_rec_cidmac(self, tree):
        """A protected record whose content type is not tls12_cid (RFC 6347 format, outer type application_data, no CID in the header) but whose MAC / additional_data is computed by the CID algorithm
        of RFC 9146 5 (cid, cid_length and length_of_DTLSInnerPlaintext in the additional data, DTLSInnerPlaintext as plaintext): RFC 9146 5 forbids applying that computation to a record of another content type."""
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES:
            return p
        ct, ver = p[0], p[1:3]
        ep = int.from_bytes(p[3:5], "big")
        sq = int.from_bytes(p[5:11], "big")
        body = self.encrypt(ct, ver, ep, sq, p[13:])
        return self._mk(p, body, nocid=True)

    def enc_rec_bad(self, tree, kind="mac"):
        """A protected record that breaks a record-protection requirement. AEAD suites: the last byte of the protected fragment (the tag) is flipped.
        CBC suites: kind 'mac' (wrong MAC), 'pad' (valid MAC, wrong padding byte), 'unaligned' (fragment not a multiple of the block length),
        'fullmac' (full-length MAC although truncated_hmac was negotiated; a wrong MAC otherwise)."""
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES or len(p) < 13:
            return p
        if SUITES[self.suite][1] == "cbc":
            if kind == "fullmac" and not (self.trunc and 4 in self.server_exts):
                kind = "mac"
            ct, ver = p[0], p[1:3]
            ep = int.from_bytes(p[3:5], "big")
            sq = int.from_bytes(p[5:11], "big")
            body = self.encrypt(ct, ver, ep, sq, p[13:], kind=kind)
            return self._mk(p, body)
        out = self.enc_rec(tree)
        if len(out) < 14:
            return out
        return out[:-1] + bytes([out[-1] ^ 0x01])

    def enc_rec_nonce(self, tree):
        """A protected record whose explicit nonce (GCM, CCM) is a fresh random 8-byte value instead of epoch || sequence number (RFC 5288 3)."""
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES or len(p) < 13 or SUITES[self.suite][1] not in ("gcm", "ccm"):
            return self.enc_rec(tree)
        ct, ver = p[0], p[1:3]
        ep = int.from_bytes(p[3:5], "big")
        sq = int.from_bytes(p[5:11], "big")
        body = self.encrypt(ct, ver, ep, sq, p[13:], explicit=os.urandom(8))
        return self._mk(p, body)

    def enc_rec_longpad(self, tree):
        """A valid CBC record whose padding is longer than the minimum (RFC 5246 6.2.3.2: any length up to 255 that fills the block); other suites have no padding: the plain valid record."""
        if self.keys is None or self.suite not in SUITES or SUITES[self.suite][1] != "cbc":
            return self.enc_rec(tree)
        return self.enc_rec_bad(tree, "longpad")

    def enc_rec_pad(self, tree):
        return self.enc_rec_bad(tree, "pad")

    def enc_rec_unaligned(self, tree):
        return self.enc_rec_bad(tree, "unaligned")

    def enc_rec_fullmac(self, tree):
        return self.enc_rec_bad(tree, "fullmac")

    def replay_seq(self):
        """The sequence number of the record the client sent last in epoch 1 (a duplicate is a replay, RFC 6347 4.1.2.6)."""
        return max(0, self.send_seq.get(1, 1) - 1)

    def seq_gap(self):
        """RFC 6347 4.1.2.6: a sequence number that skips a few numbers (inside the replay window)."""
        return self.send_seq.get(1, 1) + 3

    def seq_ahead(self):
        """A sequence number far ahead of the window (the window moves on)."""
        return self.send_seq.get(1, 1) + 200

    def seq_old(self):
        """A number that was never used and lies inside the replay window (a skipped number; the previous number if none was skipped)."""
        mx = self.send_seq.get(1, 1) - 1
        c = [s for s in self.skipped.get(1, ()) if mx - 63 <= s < mx]
        return max(c) if c else max(0, mx - 1)

    def seq_left(self):
        """A number that was never used and lies left of the replay window (a skipped number more than 64 below the highest; 70 below it otherwise)."""
        mx = self.send_seq.get(1, 1) - 1
        c = [s for s in self.skipped.get(1, ()) if s < mx - 64]
        return max(c) if c else max(0, mx - 70)

    def stale_mseq(self):
        """The message_seq of the last handshake message the client sent: lower than the next_receive_seq of the server (RFC 6347 4.2.2)."""
        return max(0, self.hs_seq - 1)

    def cid_rx_eff(self):
        """RFC 9146 3: the connection id the server puts into its records: the client's non-empty connection_id of its ClientHello, once the ServerHello answered the extension (b'' = RFC 6347 format)."""
        if self.cid_rx and 0x0036 in self.server_exts:
            return self.cid_rx
        return b""

    def dec_srv(self, r, real=None):
        """The plaintext of a protected record of the server (RFC 6347 format or the RFC 9146 4 tls12_cid format); real: the content type it must carry (the real_type of a tls12_cid record)."""
        r = bytes(r)
        if self.keys is None or self.suite not in SUITES or len(r) < 13:
            return None
        cid = self.cid_rx_eff()
        ep = int.from_bytes(r[3:5], "big")
        sq = int.from_bytes(r[5:11], "big")
        if r[0] == 25 and cid and len(r) >= 13 + len(cid):
            plain = self.decrypt(25, r[1:3], ep, sq, r[13 + len(cid):], cid)
            if plain is None or (real is not None and self.last_real_ct != real):
                return None
            return plain
        return self.decrypt(r[0], r[1:3], ep, sq, r[13:])

    def cke_fbody(self):
        """The ClientKeyExchange body of the key exchange of the selected suite, built once per message_seq and sent as fragments (RFC 6347 4.2.3)."""
        if self.cke_fkey != self.hs_seq:
            kx = SUITES[self.suite][0] if self.suite in SUITES else "psk"
            ident = struct.pack(">H", len(PSK_IDENTITY)) + PSK_IDENTITY
            if kx == "psk":
                b = ident
            else:
                pt = gen_ecdh_point()
                e = bytes([len(pt)]) + pt
                b = e if kx == "ecdhe" else ident + e
            self.cke_fb = b
            self.cke_fkey = self.hs_seq
        return self.cke_fb

    def cke_ftotal(self):
        return len(self.cke_fbody())

    def cke_foff(self, idx, n_):
        return len(self.cke_fbody()) * (idx - 1) // n_

    def cke_fpart(self, idx, n_):
        b = self.cke_fbody()
        return b[len(b) * (idx - 1) // n_: len(b) * idx // n_]

    def ccert_fbody(self):
        """The body of the client Certificate message (certificate_list with the one certificate of the client), sent as fragments (RFC 6347 4.2.3)."""
        der = self.client_cert_der("ok")
        return (len(der) + 3).to_bytes(3, "big") + len(der).to_bytes(3, "big") + der

    def ccert_ftotal(self):
        return len(self.ccert_fbody())

    def ccert_foff(self, idx, n_):
        return len(self.ccert_fbody()) * (idx - 1) // n_

    def ccert_fpart(self, idx, n_):
        b = self.ccert_fbody()
        return b[len(b) * (idx - 1) // n_: len(b) * idx // n_]

    def resend_cke_mseq(self):
        return self.cke_mseq

    def resend_fin_mseq(self):
        return self.fin_mseq

    def resend_cvd(self):
        return self.saved_cvd

    def cke_bytes(self):
        return getattr(self, "cke_body", b"\x00")

    def dec_rec(self, tree):
        p = bytes(tree)
        if self.keys is None or self.suite not in SUITES or len(p) < 13:
            return p
        ct, ver = p[0], p[1:3]
        ep = int.from_bytes(p[3:5], "big")
        sq = int.from_bytes(p[5:11], "big")
        cid = b""
        if ct == 25 and ep >= 1 and self.cid_tx() and len(p) >= 13 + len(self.cid_tx()):
            cid = self.cid_tx()
            plain = self.decrypt(ct, ver, ep, sq, p[13 + len(cid):], cid)
            if plain is None:
                return b"\xff"
            return bytes([self.last_real_ct]) + p[1:11] + len(plain).to_bytes(2, "big") + plain
        plain = self.decrypt(ct, ver, ep, sq, p[13:])
        if plain is None:
            return b"\xff"
        return p[:11] + len(plain).to_bytes(2, "big") + plain

# fixed client test key (RSA keygen takes seconds on first use, long enough for a server to retransmit its flight)
_CC_RSA_PEM = b"""-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCgOIs+VxmuJuXk
qTdRrNpk/aqoheaRR7HJfKx2SqpXFjkLGZepYasz6KBw4MuCrJEn7f54TSpls3LH
2asPTBzUqRCzu7KAOoUepf4xO2l4QG+rTyyF6d7BpO7P075vlr2C6msRwPNxBfai
QK0NSA6e8N3ANjnJ4DUXxjuoKJmyNbaEc0gxmzhyWYFX7VUAdE9Ybacr3TqIgRPU
F4BOaT4MQeGvrgHxAJzyLjcFYR09OF9JX7K54xqbd388l1EWQncFEgbXtxLESiy6
bUGhmdKyIuNDNEoI5jYNXkKDyeehNF4H6iG/ircwT8T8xbHFn7X/9F5aJeCT5tjh
re6JjqddAgMBAAECggEAIMCOTlcVy9Dty9l/knWoS17DhSGiKW6jfFG9G41V1umX
DZrUsu5hRgI20fxR/cty/Nuc2lDD6vhM7WeknULs3dgVrvgenDHaRpKeLMg9XjSl
3zoXGuTdAW7K1rctRbhl0x5CduWfnioe6boY5g8l1f3dBs7O72Ki19JRHaX3DUO0
1rFtsId1srWeO+jKUY3G3Gp/2Z9PfeFxubidC3Zjv/p9SD4kBvxdoXaRJ29381sl
juJfX6P833yKdr2qrS9Dp5YVM6hHnoqJkZqqTEFkWDJs158gPMPqdL6/kj/syz6n
Kxx99bZXlBtXWKnolzEm0dxWomyYBrmioqFeGwcRIQKBgQDMebckB97rYwrOI5pJ
IgWGgHUc+UOn31TVh0Q34DEFCSVdETF6ZTiZS2X3E1l/iBUptv1O6aZc9TnhFYFp
295zsyEhh1ZVyFv2Nvo18x307xnDM9LecM2S8eSpmdVeOWfTN9EcEjKF/Yk5IE98
LPjvONXmAX0JNgFjZdILM/H9dQKBgQDImA7k20WrZYBABp2kgMdnLNNx1OgWrfho
qTqR+ovH/vXRXW6h2zpeToPd6t8FjEMVlUpJ8J6k7sUF+/lFNTG4x5k/eVth6kpG
3ixdPUBUvabAqxRMz98sQeEy7jT9X4345yY+e8ornClx0NudWtvSeN2bA58HpgTs
lWhEF/a9SQKBgE+VwDaB6b3sWrRJHy//0e676NlSG4cnYbmKYH7u/6VaHfTPUFa3
NwRTWGiGW3tL2BDYbFdekaX0vIZi/G/baAXYXrjSGERjK4f1dgWxjqNavMhBT33M
ofbjt4Bbo7R823BWdUlbu9ZzDAn0DXvjdTCHCpnvUl9XacrqQoqhuTpRAoGAXW4d
udC70Yo0Qx4RvPZSaicB0UpGU5HyWuU/p5CYHK4PVtX62p6ewCA34VwtRos/D8V6
VZgifFXOJOxo/Sg6oYMuSNdAjgmvUPTYmxEVbqLrEWBd0y0bGKUSvEMhIUapfN5E
/ONxlgBleWK7d75DFvQ+253DK6/TKVKpvtWekikCgYEAxqP+SOzvwkhDd1ZCuv3/
UMeg3JAq1OzkLF8h2r1LZcRavyAXaxliKVzLVX7ETSRIMmucCUKb+GG6iVL2DpOy
gSVFHZWABGVEmCNFxyFKVALYoyFAFOgrd9c+6K5s/FKcMr8wREE3a/p9iT/lIcGh
aiwa2llyu1BCkREB0lHR0Xs=
-----END PRIVATE KEY-----
"""
_CC_KEYS = {"rsa": serialization.load_pem_private_key(_CC_RSA_PEM, None)}
_CC_CERTS = {}
S = Session()
if os.environ.get('DTLS_FAKE'):
    S.suite = 0x00A8
    S.keys = (b'k'*16, b'k'*16, b'iiii', b'iiii')

def gen_ecdh_point():
    """A client ECDH public value on the curve the server selected."""
    curve = S.server_ecdh[0] if S.server_ecdh else 23
    if curve == 29:
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    elif curve == 30:
        priv = x448.X448PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        priv = ec.generate_private_key(CURVES.get(curve, ec.SECP256R1)())
        pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    S.privs[bytes(pub)] = priv
    return pub

# ======================= party classes: observe every message, send them unchanged =======================
class ClientNetworkParty(NetworkParty):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # a datagram is received whole (the default 1024-byte buffer would cut the server's certificate flights)
        self.protocol_impl._buffer_size = 65535

    def send(self, message, recipient):
        try:
            S.observe_send(bytes(message))
        except Exception:
            import traceback; traceback.print_exc()
        super().send(message, recipient)

    def receive(self, message, sender):
        if message is not None:
            try:
                S.observe_recv(bytes(message))
            except Exception:
                import traceback; traceback.print_exc()
        super().receive(message, sender)

# =====================================================================================================
# Grammar. Parties: Client (Fandango) sends requests; Server (the implementation under test) replies.
# Every Client:<x> message is one record in one datagram (RFC 6347 4.1.1 several records per datagram: TODO at the end of this file).
# =====================================================================================================
<start> ::= <st_init>

# ---- states ----
# RFC 6347 4.2.4 Figure 1: flight 1 -> (HelloVerifyRequest -> flight 3) -> flight 4 -> flight 5 -> flight 6
# Messages the server sends on its own initiative: <ex_unsol_close> / <ex_unsol_hello_request> (each with the client's reply) between two exchanges of <st_established>,
# <ex_unsol_msg> in <st_closed>. The handshake states accept no such message between two exchanges (see the TODO at the end of this file).
<st_init> ::= <ex_ch_init> | <ex_ch_init_rv10> | <ex_ch_init_null_mac> | <ex_ch_init_null_mac_ecdhe> | <ex_ch_init_null_mac_ecdhe_psk> | <ex_ch_init_no_ext> | <ex_ch_init_violating> | <ex_ch_init_dtls10> | <ex_ch_init_mfl_bad> | <ex_ch_init_no_uncompressed> | <ex_ch_init_reneg_nonempty> | <ex_ch_init_declen> | <ex_ch_init_reclen> | <ex_ch_init_unknown_suite> | <ex_ch_init_sid_unknown> | <ex_ch_init_aria>  # [PFB-DTLS-T5] see README.md
<st_cookie> ::= <ex_ch_cookie> | <ex_ch_cookie_frag> | <ex_ch_cookie_bad> | <ex_ch_cookie_frag_bad> | <ex_alert_plain> | <ex_rec_bad> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_unsol_hs_alert_cookie> | <ex_unsol_hs_hr_cookie> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
# after server flight 4: PSK key exchange (SH [SKE hint] SHD)
<st_psk> ::= <ex_psk_finish> | <ex_psk_cke_ahead> | <ex_psk_finish_stale> | <ex_psk_wrong_id> | <ex_psk_bad_finished> | <ex_alert_plain> | <ex_misc_psk> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_cert_unreq_psk> | <ex_unsol_hs_alert_psk> | <ex_unsol_hs_hr_psk> | <ex_psk_early_app> | <ex_unsol_hs_close> | <ex_unsol_hs_end> | <ex_psk_ch_resend> | <ex_cke_frag2> | <ex_cke_frag3>
# after server flight 4: ECDHE_PSK key exchange (SH SKE SHD)
<st_ecdhe_psk> ::= <ex_ecdhe_psk_finish> | <ex_ecdhe_psk_cke_ahead> | <ex_ecdhe_psk_finish_stale> | <ex_ecdhe_psk_wrong_id> | <ex_ecdhe_psk_bad_point> | <ex_ecdhe_psk_bad_finished> | <ex_ecdhe_psk_cke_psk_case> | <ex_alert_plain> | <ex_misc_ecdhe_psk> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_cert_unreq_ecdhe_psk> | <ex_unsol_hs_alert_ecdhe_psk> | <ex_unsol_hs_hr_ecdhe_psk> | <ex_ecdhe_psk_early_app> | <ex_unsol_hs_close> | <ex_unsol_hs_end> | <ex_ecdhe_psk_ch_resend> | <ex_cke_frag2> | <ex_cke_frag3>
# after server flight 4: ECDHE with certificates (SH Cert SKE SHD), client certificate not requested
<st_ecdhe> ::= <ex_ecdhe_finish> | <ex_ecdhe_cke_ahead> | <ex_ecdhe_finish_stale> | <ex_ecdhe_bad_point> | <ex_ecdhe_bad_finished> | <ex_alert_plain> | <ex_misc_ecdhe> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_cert_unreq_ecdhe> | <ex_unsol_hs_alert_ecdhe> | <ex_unsol_hs_hr_ecdhe> | <ex_ecdhe_early_app> | <ex_unsol_hs_close> | <ex_unsol_hs_end> | <ex_ecdhe_ch_resend> | <ex_cke_frag2> | <ex_cke_frag3>
# after server flight 4 with CertificateRequest: the client answers with an empty Certificate (RFC 5246 7.4.6)
<st_ecdhe_cr> ::= <ex_cert_empty> | <ex_cert_empty_verify> | <ex_cke_no_cert> | <ex_cert_client> | <ex_cert_client_frag2> | <ex_cert_client_frag3> | <ex_cert_client_bad_sig> | <ex_cert_client_bad_type> | <ex_cert_client_bad_cv> | <ex_cert_client_bad_cvlist> | <ex_cert_cv_early> | <ex_ecdhe_cr_ch_resend> | <ex_alert_plain> | <ex_misc_ecdhe_cr> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_unsol_hs_alert_ecdhe_cr> | <ex_unsol_hs_hr_ecdhe_cr> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
# the states after a ServerHello that echoed client_certificate_url (RFC 6066 5: a client may send CertificateURL only then)
<st_ecdhe_cr_cu> ::= <ex_cert_empty> | <ex_cert_empty_verify> | <ex_cke_no_cert> | <ex_cert_client> | <ex_cert_client_frag2> | <ex_cert_client_frag3> | <ex_cert_client_bad_sig> | <ex_cert_client_bad_type> | <ex_cert_client_bad_cv> | <ex_cert_client_bad_cvlist> | <ex_alert_plain> | <ex_misc_ecdhe_cr> | <ex_rec_bad_type> | <ex_ccs_early> | <ex_ccs_bad> | <ex_cert_url> | <ex_cert_url_bad> | <ex_unsol_hs_alert_ecdhe_cr_cu> | <ex_unsol_hs_hr_ecdhe_cr_cu> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_established> ::= <ex_appdata> | <ex_appdata_bad> | <ex_appdata_over> | <ex_appdata_replay> | <ex_appdata_seq> | <ex_appdata_two> | <ex_appdata_longpad> | <ex_appdata_mfl_over> | <ex_rec_bad_enc> | <ex_rec_bad_type_enc> | <ex_rec_cid_none> | <ex_alert_enc> | <ex_close> | <ex_reneg> | <ex_reneg_bad> | <ex_ch_epoch0> | <ex_unsol_close> | <ex_unsol_hello_request> | <ex_unsol_warning> | <ex_unsol_app>
<st_closed> ::= '' | <ex_unsol_msg> <st_closed>

# ---- exchanges: one per request, one alternative per reply class that selects the next state ----
<ex_ch_init> ::= <Client:req_ch_init> <rsp_ch1>
<ex_ch_init_rv10> ::= <TimerControl:tm_start> <Client:req_ch_init_rv10> (<rsp_ch1_t> | <TimerEvent:tm_expired_rv10> (<st_init_after> | <ex_ch_init_retx>))  # [PFB-DTLS-T5] see README.md
<tm_expired_rv10> ::= <tm_expired>  # [PFB-DTLS-T5] see README.md
where forall <x> in <tm_expired_rv10>: tolerated("ch_record_version_10_discarded")  # [PFB-DTLS-T5] see README.md
<req_ch_init_rv10> ::= <ct_handshake> <ver_10> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_init>  # [PFB-DTLS-T5] see README.md
where forall <r> in <req_ch_init_rv10>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_init>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_init>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_init>)), 3)  # [PFB-DTLS-T5] see README.md
# every ClientHello that breaks exactly one mandatory requirement of the client (one request nonterminal each, listed below); the spec makes no reaction mandatory for them
# is mandatory for them, so every reply is accepted; a server may also silently discard the malformed ClientHello (RFC 6347 4.1.2.7 for invalid records), accepted through the timer.
# One exchange for all of them: the reply classes are the same. The two requests with a mandatory abort (RFC 6066 4 max_fragment_length, RFC 5746 3.6) have their own exchanges below.
<ex_ch_init_violating> ::= <TimerControl:tm_start> <Client:req_ch_init_violating> (<rsp_ch1_t> | <TimerEvent:tm_expired> (<st_init_after> | <ex_ch_init_retx>))
# A ClientHello that offers DTLS 1.0 (client_version {254,255}) with cipher suites that DTLS 1.0 does not define (RFC 5246 7.4.1.2: AEAD suites need 1.2): RFC 8996 makes only "MUST NOT negotiate DTLS 1.0" mandatory, so the exchange accepts every
# reply of <rsp_ch1_t> (HelloVerifyRequest of version 1.2, a flight that begins with a DTLS 1.2 ServerHello, alerts, silence through the timer); a ServerHello of version 1.0 is not derivable (<sh_head> takes <ver_12> only). Its own exchange because the conforming
# HelloVerifyRequest of a server that goes on with DTLS 1.0 is <rsp_hvr_v10c> (DTLS 1.0 on both levels, derivable only after a DTLS 1.0 client); <rsp_hvr_v10c> and the tolerated <rsp_hvr_v10_r10> derive the same bytes, but their guards exclude each other.
<ex_ch_init_dtls10> ::= <TimerControl:tm_start> <Client:req_ch_init_dtls10> (<Server:rsp_hvr_v10c> <TimerControl:tm_cancel> <st_cookie> | <rsp_ch1_t> | <TimerEvent:tm_expired> (<st_init_after> | <ex_ch_init_retx>))
<req_ch_init_dtls10> ::= <req_ch_init_dtls10_aead> | <req_ch_init_dtls10_ecc_ccm>
# RFC 6347 4.2.4 (WAITING -> SENDING on timer expiry): flight 1 is sent again (the same ClientHello, message_seq 0, a new record sequence number: the first ClientHello is recalled from the session, so the resend repeats it
# field by field) and the timer restarts with twice the value (RFC 6347 4.2.4.1: timer 2, TIMER_S2); every reply to a ClientHello is accepted, silence through the second timer
<ex_ch_init_retx> ::= <TimerControl:tm_start2> <Client:req_ch_init_rs> (<rsp_ch1_t2> | <TimerEvent:tm_expired> <st_init_after>)
<req_ch_init_rs> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c0> <ch_body_cookie>
where forall <r> in <req_ch_init_rs>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie>)), 2) and <r>.<hs_hdr_c0>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie>)), 3) and <r>.<hs_hdr_c0>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie>)), 3)
<req_ch_init_reclen_rs> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c0> <ch_body_cookie>
where forall <r> in <req_ch_init_reclen_rs>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie>)) + 16, 2) and <r>.<hs_hdr_c0>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie>)), 3) and <r>.<hs_hdr_c0>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie>)), 3)
<rsp_ch1_t2> ::= <Server:rsp_hvr_any> <TimerControl:tm_cancel2> <st_cookie> | <Server:rsp_hvr_v10c> <TimerControl:tm_cancel2> <st_cookie> | <flight_psk> <TimerControl:tm_cancel2> <st_psk> | <flight_ecdhe> <TimerControl:tm_cancel2> <st_ecdhe> | <flight_ecdhe_cu> <TimerControl:tm_cancel2> <st_ecdhe> | <flight_ecdhe_cr> <TimerControl:tm_cancel2> <st_ecdhe_cr> | <flight_ecdhe_cr_cu> <TimerControl:tm_cancel2> <st_ecdhe_cr_cu> | <flight_ecdhe_psk> <TimerControl:tm_cancel2> <st_ecdhe_psk> | <flight_psk_cid> <TimerControl:tm_cancel2> <st_psk_cid> | <flight_ecdhe_cid> <TimerControl:tm_cancel2> <st_ecdhe_cid> | <flight_ecdhe_cr_cid> <TimerControl:tm_cancel2> <st_ecdhe_cr_cid> | <flight_ecdhe_psk_cid> <TimerControl:tm_cancel2> <st_ecdhe_psk_cid> | <Server:rsp_alert_end> <TimerControl:tm_cancel2> <st_closed>
# RFC 6066 4: a max_fragment_length value outside 1..4: a server that implements the extension MUST abort with illegal_parameter (a server that checks the cookie first answers with a HelloVerifyRequest)  # [PFB-DTLS-C3] see README.md
# RFC 8422 5.1.2: ec_point_formats without uncompressed (0) together with supported groups: a server that implements ECC suites MUST abort with illegal_parameter (a server that checks the cookie first sends a HelloVerifyRequest)  # [PFB-DTLS-C3] see README.md
<ex_ch_init_no_uncompressed> ::= <Client:req_ch_init_no_uncompressed> (<Server:rsp_hvr_any> <st_cookie_nouncomp> | <Server:rsp_alert_illegal_parameter> <st_closed>)
<ex_ch_init_mfl_bad> ::= <Client:req_ch_init_mfl_bad> (<Server:rsp_hvr_any> <st_cookie_mfl> | <Server:rsp_alert_illegal_parameter> <st_closed>)
# the ClientHello that answers the HelloVerifyRequest repeats the violating hello (RFC 6347 4.2.1): own state and request per violation  # [PFB-DTLS-C3] see README.md
<st_cookie_nouncomp> ::= <ex_cookie_nouncomp_1> | <ex_cookie_nouncomp_2> | <ex_unsol_hs_alert_cookie_nouncomp> | <ex_unsol_hs_hr_cookie_nouncomp> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_cookie_mfl> ::= <ex_cookie_mfl_1> | <ex_cookie_mfl_2> | <ex_unsol_hs_alert_cookie_mfl> | <ex_unsol_hs_hr_cookie_mfl> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_cookie_reneg> ::= <ex_cookie_reneg_1> | <ex_cookie_reneg_2> | <ex_unsol_hs_alert_cookie_reneg> | <ex_unsol_hs_hr_cookie_reneg> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_cookie_declen> ::= <ex_cookie_declen_1> | <ex_unsol_hs_alert_cookie_declen> | <ex_unsol_hs_hr_cookie_declen> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<req_ch_cookie_nouncomp> ::= <req_ch_cookie>
<req_ch_cookie_mfl> ::= <req_ch_cookie>
<req_ch_cookie_reneg> ::= <req_ch_cookie>
<req_ch_cookie_declen> ::= <req_ch_cookie>
# RFC 5746 3.6: a non-empty renegotiated_connection in the initial handshake: the server MUST abort with handshake_failure
<ex_ch_init_reneg_nonempty> ::= <Client:req_ch_init_reneg_nonempty> (<Server:rsp_hvr_any> <st_cookie_reneg> | <Server:rsp_alert_handshake_failure> <st_closed>)
<rsp_alert_illegal_parameter> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <ad_illegal_parameter>
<rsp_alert_handshake_failure> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <ad_handshake_failure>
<rsp_alert_decode_error> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <ad_decode_error>
# an alert that answers an invalid record or a fatal condition is fatal (RFC 6347 4.1.2.7, RFC 5246 7.2.2)
<rsp_alert_fatal> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <alert_desc>
<rsp_enc_alert_fatal> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_fatal>: enc_alert_fatal(<a>)
# RFC 5246 6.2.3.1 / RFC 5288 3 / RFC 6347 4.1.2.1: the alert that answers a record that fails decryption (MAC, tag, padding, block length) is a fatal bad_record_mac
<rsp_enc_alert_badrec> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_badrec>: enc_alert_is(<a>, 2, 20)
# an alert that ends the connection: fatal, or the closure alert close_notify (RFC 5246 7.2.1: a party that closes sends close_notify first; it is the only warning alert that closes)
<rsp_alert_closure> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_warning> <ad_close_notify>
<rsp_alert_end> ::= <rsp_alert_fatal> | <rsp_alert_closure>
<rsp_alert_fatal_any> ::= <rsp_alert_fatal> | <rsp_enc_alert_fatal>
<rsp_enc_alert_end> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_end>: enc_alert_end(<a>)
where forall <m> in <rsp_alert_fatal>: chk('C111', <m>)
# RFC 5246 7.4.1.2: a ClientHello whose length matches neither format (extension block that ends inside an extension): the server MUST send a fatal decode_error
# (RFC 6347 4.1.2.7: an invalid record may be silently discarded: silence is accepted through the timer; an alert, if sent, is the fatal decode_error)
<ex_ch_init_declen> ::= <TimerControl:tm_start> <Client:req_ch_init_declen> (<Server:rsp_hvr_any> <TimerControl:tm_cancel> <st_cookie_declen> | <Server:rsp_alert_decode_error> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_init_after> | <ex_ch_init_declen_retx>))
<ex_ch_init_declen_retx> ::= <TimerControl:tm_start2> <Client:req_ch_init_rs> (<Server:rsp_hvr_any> <TimerControl:tm_cancel2> <st_cookie_declen> | <Server:rsp_alert_decode_error> <TimerControl:tm_cancel2> <st_closed> | <TimerEvent:tm_expired> <st_init_after>)
<req_ch_init_declen> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_declen>
where forall <r> in <req_ch_init_declen>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_declen>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_declen>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_declen>)), 3)
<ch_body_declen> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_declen>
<ch_exts_declen> ::= <ch_ext_len> <ext_ems> <ext_declen>
where forall <c> in <ch_exts_declen>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_declen> ::= <ext_type_unassigned> b'\x00\x08'
<ext_type_unassigned> ::= b'\xfe\x01'
# a record that claims more bytes than the datagram holds (RFC 6347 4.1.1, 4.2.3): invalid record, silence (timer) or a fatal alert
<ex_ch_init_reclen> ::= <TimerControl:tm_start> <Client:req_ch_init_reclen> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_init_after> | <ex_ch_init_reclen_retx>))
<ex_ch_init_reclen_retx> ::= <TimerControl:tm_start2> <Client:req_ch_init_reclen_rs> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel2> <st_closed> | <TimerEvent:tm_expired> <st_init_after>)
# RFC 5246 7.4.1.2 / 7.4.1.3: a ClientHello with a session_id the server does not know; the refusal is a full handshake (a fresh session_id)
<ex_ch_init_sid_unknown> ::= <Client:req_ch_init_sid_unknown> <rsp_ch1>
<req_ch_init_sid_unknown> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_sid_unknown>
where forall <r> in <req_ch_init_sid_unknown>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_sid_unknown>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_sid_unknown>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_sid_unknown>)), 3)
<ch_body_sid_unknown> ::= <ch_version> <ch_random> <ch_sid_unknown> <ch_cookie_empty> <ch_hello_tail>
<ch_sid_unknown> ::= <sid_unknown_len> <sid_unknown_bytes>
<sid_unknown_len> ::= r'[\x01-\x20]'
<sid_unknown_bytes> ::= <byte>{n(<sid_unknown_len>)}
<req_ch_init_violating> ::= <req_ch_init_no_reneg> | <req_ch_init_sigalgs_empty> | <req_ch_init_sigalgs_anon> | <req_ch_init_ecc_ext_only> | <req_ch_init_rc4_suite> | <req_ch_init_null_suite> | <req_ch_init_anon_suite> | <req_ch_init_rsa_suite> | <req_ch_init_ffdhe_suite> | <req_ch_init_ffdh_suite> | <req_ch_init_ecdh_suite> | <req_ch_init_no_null_comp> | <req_ch_init_sni_dup> | <req_ch_init_ext_dup> | <req_ch_init_trunc_hmac_bad> | <req_ch_init_cert_url_bad> | <req_ch_init_client_cert_type_x509> | <req_ch_init_server_cert_type_x509> | <req_ch_init_alpn_bad> | <req_ch_init_cid_bad> | <req_ch_init_status_nonce_bad> | <req_ch_init_trusted_ca_bad> | <req_ch_init_sni_unknown> | <req_ch_init_alpn_unknown> | <req_ch_init_pf_extra>
# further ClientHellos that each break one mandatory requirement of the client (any reply is accepted)
<rsp_ch1> ::= <rsp_ch1_cont> | <Server:rsp_alert_end> <st_closed>
<rsp_ch1_t> ::= <Server:rsp_hvr_any> <TimerControl:tm_cancel> <st_cookie> | <flight_psk> <TimerControl:tm_cancel> <st_psk> | <flight_ecdhe> <TimerControl:tm_cancel> <st_ecdhe> | <flight_ecdhe_cu> <TimerControl:tm_cancel> <st_ecdhe> | <flight_ecdhe_cr> <TimerControl:tm_cancel> <st_ecdhe_cr> | <flight_ecdhe_cr_cu> <TimerControl:tm_cancel> <st_ecdhe_cr_cu> | <flight_ecdhe_psk> <TimerControl:tm_cancel> <st_ecdhe_psk> | <flight_psk_cid> <TimerControl:tm_cancel> <st_psk_cid> | <flight_ecdhe_cid> <TimerControl:tm_cancel> <st_ecdhe_cid> | <flight_ecdhe_cr_cid> <TimerControl:tm_cancel> <st_ecdhe_cr_cid> | <flight_ecdhe_psk_cid> <TimerControl:tm_cancel> <st_ecdhe_psk_cid> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed>
<rsp_ch1_cont> ::= <Server:rsp_hvr_any> <st_cookie> | <flight_psk> <st_psk> | <flight_ecdhe> <st_ecdhe> | <flight_ecdhe_cu> <st_ecdhe> | <flight_ecdhe_cr> <st_ecdhe_cr> | <flight_ecdhe_cr_cu> <st_ecdhe_cr_cu> | <flight_ecdhe_psk> <st_ecdhe_psk> | <flight_psk_cid> <st_psk_cid> | <flight_ecdhe_cid> <st_ecdhe_cid> | <flight_ecdhe_cr_cid> <st_ecdhe_cr_cid> | <flight_ecdhe_psk_cid> <st_ecdhe_psk_cid>
<ex_ch_cookie> ::= <Client:req_ch_cookie> <rsp_ch2>
# the same second ClientHello as two overlapping fragments in two datagrams (RFC 6347 4.2.3)
<ex_ch_cookie_frag> ::= <Client:req_ch_cookie_f1> (<Client:req_ch_cookie_f2_any> <rsp_ch2> | <Server:rsp_hvr_frag1> <st_cookie> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md
<req_ch_cookie_f2_any> ::= <req_ch_cookie_f2> | <req_ch_cookie_f2_ov>
# ... with the second fragment overlapping the first (RFC 6347 4.2.3: implementations MUST handle overlapping fragment ranges)
# a second ClientHello with a cookie that is not the HelloVerifyRequest's (RFC 6347 4.2.1: the server SHOULD treat it like a ClientHello without cookie), or that changes
# the random of the first one (RFC 6347 4.2.1: the client MUST repeat it): the spec makes no reaction mandatory, every reply is accepted, silence through the timer
<ex_ch_cookie_bad> ::= <TimerControl:tm_start> <Client:req_ch_cookie_bad> <rsp_ch2_any>
<req_ch_cookie_bad> ::= <req_ch_cookie_wrong> | <req_ch_cookie_changed>
<rsp_ch2_any> ::= <Server:rsp_hvr_any> <TimerControl:tm_cancel> <st_cookie> | <Server:rsp_hvr_v10c> <TimerControl:tm_cancel> <st_cookie> | <flight_psk> <TimerControl:tm_cancel> <st_psk> | <flight_ecdhe> <TimerControl:tm_cancel> <st_ecdhe> | <flight_ecdhe_cu> <TimerControl:tm_cancel> <st_ecdhe> | <flight_ecdhe_cr> <TimerControl:tm_cancel> <st_ecdhe_cr> | <flight_ecdhe_cr_cu> <TimerControl:tm_cancel> <st_ecdhe_cr_cu> | <flight_ecdhe_psk> <TimerControl:tm_cancel> <st_ecdhe_psk> | <flight_psk_cid> <TimerControl:tm_cancel> <st_psk_cid> | <flight_ecdhe_cid> <TimerControl:tm_cancel> <st_ecdhe_cid> | <flight_ecdhe_cr_cid> <TimerControl:tm_cancel> <st_ecdhe_cr_cid> | <flight_ecdhe_psk_cid> <TimerControl:tm_cancel> <st_ecdhe_psk_cid> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_cookie>
<rsp_ch2> ::= <Server:rsp_hvr_any> <st_cookie> | <Server:rsp_hvr_v10c> <st_cookie> | <flight_psk> <st_psk> | <flight_ecdhe> <st_ecdhe> | <flight_ecdhe_cu> <st_ecdhe> | <flight_ecdhe_cr> <st_ecdhe_cr> | <flight_ecdhe_cr_cu> <st_ecdhe_cr_cu> | <flight_ecdhe_psk> <st_ecdhe_psk> | <flight_psk_cid> <st_psk_cid> | <flight_ecdhe_cid> <st_ecdhe_cid> | <flight_ecdhe_cr_cid> <st_ecdhe_cr_cid> | <flight_ecdhe_psk_cid> <st_ecdhe_psk_cid> | <Server:rsp_alert_end> <st_closed>
<flight_psk> ::= <rsp_sh_psk> <rsp_ske_hint>? <Server:rsp_shd>
<flight_ecdhe> ::= <rsp_sh_ecdhe> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <Server:rsp_shd>
<flight_ecdhe_cr> ::= <rsp_sh_ecdhe> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <rsp_certreq> <Server:rsp_shd>
<flight_ecdhe_psk> ::= <rsp_sh_ecdhe_psk> <rsp_ske_ecdhe_psk> <Server:rsp_shd>
<ex_psk_finish> ::= <Client:req_cke_psk> <Client:req_ccs> <Client:req_epoch_extra>? <Client:req_fin> <flight6_or_alert>
<ex_ecdhe_finish> ::= <Client:req_cke_ecdhe> <Client:req_ccs> <Client:req_epoch_extra>? <Client:req_fin> <flight6_or_alert>
<ex_ecdhe_psk_finish> ::= <Client:req_cke_ecdhe_psk> <Client:req_ccs> <Client:req_epoch_extra>? <Client:req_fin> <flight6_or_alert>
# RFC 5246 7.3 (F4): application data MUST NOT be sent before the handshake is complete: a protected application_data record (epoch 1) between the client's ChangeCipherSpec and its Finished; the server discards it
# (silence) or answers with a fatal alert, and the handshake can go on with the Finished (<flight6_or_alert>)
<ex_psk_early_app> ::= <Client:req_cke_psk> <Client:req_ccs> <TimerControl:tm_start> <Client:req_appdata> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <Client:req_fin> <flight6_or_alert>)
<ex_ecdhe_early_app> ::= <Client:req_cke_ecdhe> <Client:req_ccs> <TimerControl:tm_start> <Client:req_appdata> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <Client:req_fin> <flight6_or_alert>)
<ex_ecdhe_psk_early_app> ::= <Client:req_cke_ecdhe_psk> <Client:req_ccs> <TimerControl:tm_start> <Client:req_appdata> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <Client:req_fin> <flight6_or_alert>)
# RFC 6347 4.2.2 (C17): a handshake message whose message_seq is below next_receive_seq MUST be discarded: after the retransmitted ClientKeyExchange (<req_cke_stale>, between CCS and Finished)
# the handshake goes on as if it had not been sent: the only accepted reply to the Finished is the server's flight 6 (no alert, no silence)
<ex_psk_finish_stale> ::= <Client:req_cke_psk> <Client:req_ccs> <Client:req_cke_stale> <Client:req_fin> <flight6> <st_established>
<ex_ecdhe_finish_stale> ::= <Client:req_cke_ecdhe> <Client:req_ccs> <Client:req_cke_stale> <Client:req_fin> <flight6> <st_established>
<ex_ecdhe_psk_finish_stale> ::= <Client:req_cke_ecdhe_psk> <Client:req_ccs> <Client:req_cke_stale> <Client:req_fin> <flight6> <st_established>
# RFC 6347 4.2.4 (FINISHED): right after flight 6 the client either goes on or retransmits its last flight (flight 5: ClientKeyExchange, ChangeCipherSpec, Finished, with new record sequence numbers, the same
# handshake messages); the node that sent the last flight MUST answer with a retransmit of its own last flight (flight 6): no silence and no timer. Offered only here, where every tested server keeps its flight for retransmission
# (Mbed TLS drops it with the first application data): the position, not a state of its own.
<flight6_or_alert> ::= <flight6> (<st_established> | <ex_flight5_resend>) | <Server:rsp_alert_fatal_any> <st_closed>
<ex_flight5_resend> ::= <Client:req_cke_resend> <Client:req_ccs_resend> <Client:req_fin_resend> <flight6> <st_established>
<req_cke_resend> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_key_exchange> <hs_hdr_resend> <cke_resend_body>
<hs_hdr_resend> ::= <hs_len> <hs_mseq_cke_rs> <hs_foff0> <hs_flen>
<hs_mseq_cke_rs> ::= <byte>{2} := be(S.resend_cke_mseq(), 2)
<cke_resend_body> ::= <byte>+ := S.cke_bytes()
where forall <r> in <req_cke_resend>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_resend_body>)), 2) and <r>.<hs_hdr_resend>.<hs_len> == be(len(bytes(<r>.<cke_resend_body>)), 3) and <r>.<hs_hdr_resend>.<hs_flen> == be(len(bytes(<r>.<cke_resend_body>)), 3)
<req_ccs_resend> ::= <ct_ccs> <ver_12> <epoch0> <rec_seq0> b'\x00\x01' b'\x01'
<req_fin_resend> ::= <enc_rec_fin_rs>
<enc_rec_fin_rs> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_fin_rs>)
<plain_rec_fin_rs> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> b'\x00\x18' <fin_msg_rs> := S.dec_rec(<enc_rec_fin_rs>)
<fin_msg_rs> ::= <ht_finished> b'\x00\x00\x0c' <hs_mseq_fin_rs> <hs_foff0> b'\x00\x00\x0c' <fin_verify_rs>
<hs_mseq_fin_rs> ::= <byte>{2} := be(S.resend_fin_mseq(), 2)
<fin_verify_rs> ::= <byte>{12}
where forall <m> in <fin_msg_rs>: <m>.<fin_verify_rs> == S.resend_cvd()
# RFC 6347 4.2.8: a ClientHello at epoch 0 (message_seq 0, empty cookie, the record sequence number continues the epoch-0 count) while the association exists: the server answers with a HelloVerifyRequest
# (the association stays usable), a new handshake or an alert; silence leaves the old association in <st_established> (accepted through the timer)
# The reply decides the state: a HelloVerifyRequest leads to <st_cookie> (the second ClientHello with the cookie, then the new handshake: S.new_assoc starts the handshake state anew at the server's ServerHello, the record numbers continue),
# a ServerHello flight (a server that needs no cookie) to the state of its key exchange, an alert to <st_closed>; only silence leaves the old association in <st_established>
# the server may also answer a ClientHello at epoch 0 on the existing association with an alert protected under the current epoch (a fatal or closure alert ends the connection, a warning leaves the association usable, RFC 5246 7.2)
<ex_ch_epoch0> ::= <TimerControl:tm_start> <Client:req_ch_epoch0> (<rsp_ch1_t> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <Client:req_close_notify> <st_closed> | <Server:rsp_enc_alert_warn> <TimerControl:tm_cancel> <st_established> | <TimerEvent:tm_expired> <st_established>)
<req_ch_epoch0> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c0> <ch_body_init>
<hs_hdr_c0> ::= <hs_len> <hs_mseq_0> <hs_foff0> <hs_flen>
<hs_mseq_0> ::= b'\x00\x00'
where forall <r> in <req_ch_epoch0>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_init>)), 2) and <r>.<hs_hdr_c0>.<hs_len> == be(len(bytes(<r>.<ch_body_init>)), 3) and <r>.<hs_hdr_c0>.<hs_flen> == be(len(bytes(<r>.<ch_body_init>)), 3)
<flight6> ::= <rsp_nst>? <Server:rsp_ccs> (<Server:rsp_fin_enc> | <Server:rsp_fin_enc_first> <Server:rsp_fin_enc_mid>* <Server:rsp_fin_enc_last>)
# RFC 5077 3.2/3.3: a NewSessionTicket is sent exactly if the ServerHello carried a (zero-length) SessionTicket extension
where forall <f> in <flight6>: nst_ok(<f>)
# wrong PSK identity (RFC 4279 2): the server may answer unknown_psk_identity, or stay silent (timer)
# RFC 4279 2: a server that does not know the identity MAY answer unknown_psk_identity, or continue as if the identity existed with an incorrect key (it then sends nothing after the ClientKeyExchange and fails after
# the client's Finished with decrypt_error / bad_record_mac): after silence the client sends ChangeCipherSpec and a Finished (its key is not the server's made-up key: <req_fin_bad>) and accepts a fatal alert, plain or protected, or silence
<ex_psk_wrong_id> ::= <TimerControl:tm_start> <Client:req_cke_psk_wrong_id> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <Client:req_ccs> <TimerControl:tm_start> <Client:req_fin_bad> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_closed> | <ex_flight5_retx>)))
# wrong key: Finished whose verify_data is wrong (RFC 5246 7.4.9)
<ex_ecdhe_bad_finished> ::= <Client:req_cke_ecdhe> <Client:req_ccs> <TimerControl:tm_start> <Client:req_fin_bad> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_closed> | <ex_flight5_retx>))
<ex_ecdhe_psk_bad_finished> ::= <Client:req_cke_ecdhe_psk> <Client:req_ccs> <TimerControl:tm_start> <Client:req_fin_bad> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_closed> | <ex_flight5_retx>))
# RFC 6347 4.2.7: after the alert the offending Finished is sent again (<ex_fin_bad_again>): a new alert or silence are accepted
<ex_fin_bad_again> ::= <TimerControl:tm_start> <Client:req_fin_bad_again> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_fin_bad_again> ::= <req_fin_bad>
<ex_psk_bad_finished> ::= <Client:req_cke_psk> <Client:req_ccs> <TimerControl:tm_start> <Client:req_fin_bad> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <ex_fin_bad_again> | <TimerEvent:tm_expired> (<st_closed> | <ex_flight5_retx>))
# RFC 6347 4.2.4 WAITING -> SENDING on timer expiry: the whole flight 5 (ClientKeyExchange, ChangeCipherSpec, Finished: the same handshake messages, new record sequence numbers) is sent again and the timer restarts with twice the value (RFC 6347 4.2.4.1);
# every reply is accepted: the alert, or silence under the second timer
<ex_flight5_retx> ::= <Client:req_cke_resend> <Client:req_ccs_resend> <TimerControl:tm_start2> <Client:req_fin_bad_again> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel2> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
# RFC 6347 4.2.4 (WAITING): the client retransmits its previous flight (flight 3: the second ClientHello, message_seq 1) after the server's flight 4; the server's retransmitted flight 4 is accepted, as is an alert or silence (the server need not answer a duplicate)
<req_ch_cookie_rs> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c2> <ch_body_cookie>
<hs_hdr_c2> ::= <hs_len> <hs_mseq_1> <hs_foff0> <hs_flen>
<hs_mseq_1> ::= b'\x00\x01'
where forall <r> in <req_ch_cookie_rs>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie>)), 2) and <r>.<hs_hdr_c2>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie>)), 3) and <r>.<hs_hdr_c2>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie>)), 3)
<ex_psk_ch_resend> ::= <TimerControl:tm_start> <Client:req_ch_cookie_rs> (<flight_psk> <TimerControl:tm_cancel> <st_psk> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_psk>)
<ex_ecdhe_ch_resend> ::= <TimerControl:tm_start> <Client:req_ch_cookie_rs> (<flight_ecdhe> <TimerControl:tm_cancel> <st_ecdhe> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_ecdhe>)
<ex_ecdhe_cr_ch_resend> ::= <TimerControl:tm_start> <Client:req_ch_cookie_rs> (<flight_ecdhe_cr> <TimerControl:tm_cancel> <st_ecdhe_cr> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_ecdhe_cr>)
<ex_ecdhe_psk_ch_resend> ::= <TimerControl:tm_start> <Client:req_ch_cookie_rs> (<flight_ecdhe_psk> <TimerControl:tm_cancel> <st_ecdhe_psk> | <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_ecdhe_psk>)
# application data has no mandatory answer: silence is accepted with the timer
<ex_appdata> ::= <TimerControl:tm_start> <Client:req_appdata> (<Server:rsp_enc_app> <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
# RFC 5246 7.2.1: the other party answers with close_notify, unless it closed first (a server that already sent its own close_notify stays silent)
# RFC 5246 7.2.1: the other party MUST respond with a close_notify of its own: silence is not accepted (no timer)
<ex_close> ::= <Client:req_close_notify> <Server:rsp_enc_alert_end> <st_closed>
<ex_alert_plain> ::= <Client:req_alert_plain> <st_closed>
<ex_unsol_msg> ::= <Server:rsp_unsol>
<rsp_unsol> ::= <rsp_alert_plain> | <rsp_enc_alert> | <rsp_enc_app>
<rsp_alert_any> ::= <rsp_alert_plain> | <rsp_enc_alert>

# timers: initial retransmission timer (RFC 6347 4.2.4.1)
<tm_start> ::= <timer_start> := 'start: 1 (' + TIMER_S + ')\n'
<tm_cancel> ::= <timer_cancel> := 'cancel: 1\n'
<tm_expired> ::= <timer_expired>
# RFC 6347 4.2.4.1: the retransmission timer is doubled after each retransmission (up to 60 s): the second timer of a retransmitted flight runs twice as long (timer 2; the driver's response_timeout of the servers is longer than it)
<tm_start2> ::= <timer_start> := 'start: 2 (' + TIMER_S2 + ')\n'
<tm_cancel2> ::= <timer_cancel> := 'cancel: 2\n'

# ---- shared field rules ----
# content types (RFC 5246 6.2.1, RFC 6347 4.1)
<ct_handshake> ::= b'\x16'
<ct_ccs> ::= b'\x14'
<ct_alert> ::= b'\x15'
<ct_app> ::= b'\x17'
# protocol versions: DTLS 1.2 {254,253}, DTLS 1.0 {254,255} (RFC 6347 4.1; DTLS 1.0 only as record/hello compat value, RFC 8996)
<ver_12> ::= b'\xfe\xfd'
<ver_10> ::= b'\xfe\xff'
<rec_version> ::= <ver_12> | <ver_10>
where forall <v> in <rec_version>: bytes(<v>) == b'\xfe\xfd' or not sent_by_client(<v>) or not tolerated("ch_record_version_10_discarded")  # [PFB-DTLS-T5] see README.md
<epoch0> ::= b'\x00\x00'
<epoch_enc> ::= b'\x00' r'[\x01-\xff]'
<seq48> ::= <byte>{6}
<rec_len> ::= <byte>{2}
# the length of a plain record that is the source of a converter pair (a nonterminal of its own: Fandango evaluates the computed repetition `{n(<rec_len>)}` of the encrypted record over the whole subtree)
<rec_len_p> ::= <byte>{2}
# RFC 5246 6.2.1-6.2.3, 6.2.1 (no zero-length fragments of handshake/alert/ccs): record-length requirements on the server's records, evaluated by the party class
where forall <l> in <rec_len>: chk('C148', <l>) and chk('C150', <l>) and chk('C151', <l>) and chk('C149', <l>) and chk('C100', <l>)
<hs_len> ::= <byte>{3}
<hs_flen> ::= <byte>{3}
<hs_mseq> ::= <byte>{2}
<hs_foff0> ::= b'\x00\x00\x00'
# handshake types (RFC 5246 7.4, RFC 6347 4.2.2)
<ht_client_hello> ::= b'\x01'
<ht_server_hello> ::= b'\x02'
<ht_hello_verify_request> ::= b'\x03'
<ht_new_session_ticket> ::= b'\x04'
<ht_certificate> ::= b'\x0b'
<ht_server_key_exchange> ::= b'\x0c'
<ht_certificate_request> ::= b'\x0d'
<ht_server_hello_done> ::= b'\x0e'
<ht_client_key_exchange> ::= b'\x10'
<ht_finished> ::= b'\x14'

# ---- sent record headers: epoch and sequence number from the observed session ----
<rec_seq0> ::= <byte>{6} := be(S.rec_seq(0), 6)
<rec_seq0_first> ::= <byte>{6} := (S.reset() or be(0, 6))
<hs_hdr_c> ::= <hs_len> <hs_mseq_c> <hs_foff0> <hs_flen>
<hs_mseq_c> ::= <byte>{2} := be(S.hs_seq, 2)
<rec_seq1> ::= <byte>{6} := be(S.rec_seq(max(1, S.epoch)), 6)


# ---- ClientHellos that break one mandatory requirement each ----
# RFC 7627 5.2: no extended_master_secret extension. The one request that breaks it is <req_ch_init_no_ext>, a ClientHello without the extensions field (below):
# RFC 5246 7.4.1.2 makes the server accept such a ClientHello (mandatory), so its exchange <ex_ch_init_no_ext> accepts only the continuing replies.
# RFC 5746 3.4: neither renegotiation_info nor the SCSV
<req_ch_init_no_reneg> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_no_reneg>
where forall <r> in <req_ch_init_no_reneg>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_no_reneg>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_no_reneg>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_no_reneg>)), 3)
<ch_body_no_reneg> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_noscsv> <ch_compression> <ch_exts_no_reneg>
<ch_exts_no_reneg> ::= <ch_ext_len> <ext_sni>? <ext_sigalgs>? <ext_ems> <ext_session_ticket>? <ext_alpn>?
where forall <c> in <ch_exts_no_reneg>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
# RFC 8422 4: ECC extensions without any ECC cipher suite
<req_ch_init_ecc_ext_only> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_ecc_ext_only>
where forall <r> in <req_ch_init_ecc_ext_only>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_ecc_ext_only>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_ecc_ext_only>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_ecc_ext_only>)), 3)
<ch_body_ecc_ext_only> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk> <ch_compression> <ch_exts_ecc_ext_only>
<ch_exts_ecc_ext_only> ::= <ch_ext_len> <ext_groups> <ext_point_formats> <ext_reneg> <ext_ems>
where forall <c> in <ch_exts_ecc_ext_only>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
# RFC 8422 5.1: ec_point_formats without the uncompressed format (0)
<req_ch_init_no_uncompressed> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_no_uncompressed>
where forall <r> in <req_ch_init_no_uncompressed>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_no_uncompressed>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_no_uncompressed>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_no_uncompressed>)), 3)
<ch_body_no_uncompressed> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ecdhe> <ch_compression> <ch_exts_no_uncompressed>
<ch_exts_no_uncompressed> ::= <ch_ext_len> <ext_groups> <ext_point_formats_compressed> <ext_sigalgs> <ext_reneg> <ext_ems>
where forall <c> in <ch_exts_no_uncompressed>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<cs_vec_psk_noscsv> ::= <cs_len> <cs_psk>+
where forall <v> in <cs_vec_psk_noscsv>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<ext_point_formats_compressed> ::= <ext_type_ecpf> b'\x00\x02\x01' <ecpf_prime>
# RFC 8422 5.1.2: uncompressed plus another format (a client MUST NOT support other formats for the specified curves)
<ext_point_formats_extra> ::= <ext_type_ecpf> <ext_len_p> <ecpf_len_c> <ecpf_list_extra>
<ecpf_len_c> ::= <byte>
<ecpf_list_extra> ::= <ecpf_uncompressed> <ecpf_other>+ | <ecpf_other>+ <ecpf_uncompressed> | <ecpf_other>+ <ecpf_uncompressed> <ecpf_other>+
where forall <e> in <ext_point_formats_extra>: <e>.<ext_len_p> == be(len(bytes(<e>)) - 4, 2) and <e>.<ecpf_len_c> == be(len(bytes(<e>)) - 5, 1)
<req_ch_init_pf_extra> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_pf_extra>
where forall <r> in <req_ch_init_pf_extra>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_pf_extra>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_pf_extra>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_pf_extra>)), 3)
<ch_body_pf_extra> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ecdhe> <ch_compression> <ch_exts_pf_extra>
<ch_exts_pf_extra> ::= <ch_ext_len> <ext_groups> <ext_point_formats_extra> <ext_sigalgs> <ext_reneg> <ext_ems>
where forall <c> in <ch_exts_pf_extra>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)

# ---- ClientHello (RFC 5246 7.4.1.2, RFC 6347 4.2.1) ----
<req_ch_init> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_init>
<cs_null_with_null_null> ::= b'\x00\x00'
<cs_rsa_rc4_128_sha> ::= b'\x00\x05'
<cs_rsa_aes128_cbc_sha> ::= b'\x00\x2f'
<cs_dhe_rsa_aes128_gcm> ::= b'\x00\x9e'
<cs_dh_anon_aes128_cbc_sha> ::= b'\x00\x34'
<cs_ecdh_ecdsa_aes128_cbc_sha> ::= b'\xc0\x04'
<cs_dh_rsa_aes128_cbc_sha> ::= b'\x00\x31'
# Second ClientHello (RFC 6347 4.2.1): repeats version, random, session_id, cipher_suites, compression_methods and extensions of the first one and carries the
# HelloVerifyRequest cookie. The repeated values are recalled from the first ClientHello that the party class recorded (recording/recalling pair); every
# generator sits on one value nonterminal (version, random, cipher-suite bytes, ...), its length field is recalled with it (computed repetition) and the
# record/handshake length fields are `where` equalities.
# The record sequence number of the second ClientHello and of its fragments / variants (<req_ch_cookie_f1>, <req_ch_cookie_f2*>, <req_ch_cookie_wrong>, <req_ch_cookie_changed>) may skip numbers (RFC 6347 4.1.1/4.1.2.6: numbers only have to be unique and increasing; <rec_seq0_c2> adds a random gap of 0..2^24). Every other field of this request is
# recalled from the first ClientHello, so without the gap the request is deterministic: Fandango then needs ten generations (~4 s, "Stopped refilling the population after 5 duplicates") and raises its MAX_REPETITION to 777,
# after which the re-routing at the server's first flight took 24-28 s (measured on Scandium, dev runs with --fandango-log DEBUG; verify.py rejects a silence over 35 s). With the gap the request is sent at once (0.8 s median).
<req_ch_cookie> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_cookie>
# the same gap is used by the other requests whose every other field is recalled or fixed (<req_ch_init_rs>, <req_ch_init_reclen_rs>, <req_ch_epoch0>, <req_cke_resend>, <req_cke_psk>): without a random field Fandango refills its population for ten generations (seconds per request)
<rec_seq0_c2> ::= <byte>{6} := be(S.rec_seq(0) + random.randint(0, 1 << 24), 6)
where forall <r> in <req_ch_cookie>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie>)), 3)
<ch_body_cookie> ::= <ch2_version> <ch2_random> <ch2_sid> <ch_cookie> <ch2_cs> <ch2_comp> <ch2_ext>
<ch2_recver> ::= <byte>{2} := S.c1_recver()
<ch2_version> ::= <byte>{2} := S.c1_version()
<ch2_random> ::= <byte>{32} := S.c1_random()
<ch2_sid> ::= <ch2_sid_len> <ch2_sid_bytes>
<ch2_sid_len> ::= <byte> := be(len(S.c1_sid()), 1)
<ch2_sid_bytes> ::= <byte>{n(<ch2_sid_len>)} := S.c1_sid()
<ch2_cs> ::= <ch2_cs_len> <ch2_cs_bytes>
<ch2_cs_len> ::= <byte>{2} := be(len(S.c1_cs()), 2)
<ch2_cs_bytes> ::= <byte>{n(<ch2_cs_len>)} := S.c1_cs()
<ch2_comp> ::= <ch2_comp_len> <ch2_comp_bytes>
<ch2_comp_len> ::= <byte> := be(len(S.c1_comp()), 1)
<ch2_comp_bytes> ::= <byte>{n(<ch2_comp_len>)} := S.c1_comp()
<ch2_ext> ::= (<ch2_ext_len> <ch2_ext_bytes>)? := S.c1_ext_block()  # [PFB-DTLS-C1] see README.md
<ch2_ext_len> ::= <byte>{2} := be(len(S.c1_ext()), 2)
<ch2_ext_bytes> ::= <byte>{n(<ch2_ext_len>)} := S.c1_ext()
# the same second ClientHello as two fragments (RFC 6347 4.2.3): part 1 = first half of the body, part 2 = rest (from the middle, or 8 bytes earlier = overlapping)
<req_ch_cookie_f1> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <ch2_total_len> <hs_mseq_c> <hs_foff0> <ch2_flen_1> <ch2_part_1>
where forall <r> in <req_ch_cookie_f1>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch2_part_1>)), 2)
<req_ch_cookie_f2> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <ch2_total_len> <ch2_mseq_f> <ch2_foff_2> <ch2_flen_2> <ch2_part_2>
where forall <r> in <req_ch_cookie_f2>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch2_part_2>)), 2)
<req_ch_cookie_f2_ov> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <ch2_total_len> <ch2_mseq_f> <ch2_foff_2ov> <ch2_flen_2ov> <ch2_part_2ov>
where forall <r> in <req_ch_cookie_f2_ov>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch2_part_2ov>)), 2)
<ch2_total_len> ::= <byte>{3} := be(S.c2_total(), 3)
<ch2_mseq_f> ::= <byte>{2} := be(S.frag_mseq, 2)
<ch2_foff_2> ::= <byte>{3} := be(S.c2_off(2), 3)
<ch2_foff_2ov> ::= <byte>{3} := be(S.c2_off(2, 8), 3)
<ch2_flen_1> ::= <byte>{3} := be(len(S.c2_part(1)), 3)
<ch2_flen_2> ::= <byte>{3} := be(len(S.c2_part(2)), 3)
<ch2_flen_2ov> ::= <byte>{3} := be(len(S.c2_part(2, 8)), 3)
<ch2_part_1> ::= <byte>{n(<ch2_flen_1>)} := S.c2_part(1)
<ch2_part_2> ::= <byte>{n(<ch2_flen_2>)} := S.c2_part(2)
<ch2_part_2ov> ::= <byte>{n(<ch2_flen_2ov>)} := S.c2_part(2, 8)
where forall <r> in <req_ch_init>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_init>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_init>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_init>)), 3)

<ch_body_init> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <ch_hello_tail>
<ch_version> ::= <ver_12>
<ch_random> ::= <byte>{32}
<ch_sid> ::= b'\x00'
<ch_cookie_empty> ::= b'\x00'
# the HelloVerifyRequest cookie recorded by the party class (RFC 6347 4.2.1)
<ch_cookie> ::= <ch_cookie_len> <ch_cookie_bytes>
<ch_cookie_len> ::= <byte> := be(len(S.cookie), 1)
<ch_cookie_bytes> ::= <byte>{n(<ch_cookie_len>)} := S.cookie
# compression_methods<1..2^8-1> (RFC 5246 7.4.1.2): the list contains null; other methods (deflate(1), unassigned values) in either order next to it; the server picks null
<ch_compression> ::= <comp_list_null> | <comp_list_deflate_null> | <comp_list_null_deflate> | <comp_list_other_null> | <comp_list_null_other>
<comp_list_null> ::= b'\x01' <cm_null>
<comp_list_deflate_null> ::= b'\x02' <cm_deflate> <cm_null>
<comp_list_null_deflate> ::= b'\x02' <cm_null> <cm_deflate>
<comp_list_other_null> ::= b'\x02' <cm_other> <cm_null>
<comp_list_null_other> ::= b'\x02' <cm_null> <cm_other>
<cm_null> ::= b'\x00'
<cm_deflate> ::= b'\x01'
<cm_other> ::= r'[\x40-\x7f]'

# cipher suites with their extensions: ECC extensions (supported groups, point formats) only when an ECC suite is proposed (RFC 8422 4)
# RFC 5746 3.4: the initial ClientHello carries the SCSV or an empty renegotiation_info (or both): built from alternatives (SCSV + optional extension | no SCSV + extension)
<ch_hello_tail> ::= <cs_vec_psk_s> <ch_compression> <ch_extensions_noecc> | <cs_vec_psk_n> <ch_compression> <ch_extensions_noecc_r> | <ch_cipher_suites_ecc_s> <ch_compression> <ch_extensions> | <ch_cipher_suites_ecc_n> <ch_compression> <ch_extensions_r>
<ch_cipher_suites_ecc_s> ::= <cs_vec_ecdhe_s> | <cs_vec_ecdhe_psk_s> | <cs_vec_mixed_s>
<ch_cipher_suites_ecc_n> ::= <cs_vec_ecdhe_n> | <cs_vec_ecdhe_psk_n> | <cs_vec_mixed_n>
<cs_vec_psk_s> ::= <cs_len> <cs_psk>+ <cs_scsv>
<cs_vec_psk_n> ::= <cs_len> <cs_psk>+
<cs_vec_ecdhe_s> ::= <cs_len> <cs_ecdhe>+ <cs_scsv>
<cs_vec_ecdhe_n> ::= <cs_len> <cs_ecdhe>+
<cs_vec_ecdhe_psk_s> ::= <cs_len> <cs_ecdhe_psk>+ <cs_scsv>
<cs_vec_ecdhe_psk_n> ::= <cs_len> <cs_ecdhe_psk>+
<cs_vec_mixed_s> ::= <cs_len> (<cs_psk> | <cs_ecdhe> | <cs_ecdhe_psk>){2,6} <cs_scsv>
<cs_vec_mixed_n> ::= <cs_len> (<cs_psk> | <cs_ecdhe> | <cs_ecdhe_psk>){2,6}
# cipher suite lists: PSK, ECDHE (certificates), ECDHE_PSK and a mix (RFC 5246 7.4.1.2); never RC4/RSA/FFDHE (RFC 6347 4.1.2.2, RFC 10015); the NULL-with-MAC suites only in <req_ch_init_null_mac>
<cs_vec_psk> ::= <cs_len> <cs_psk>+ <cs_scsv>?
<cs_vec_ecdhe> ::= <cs_len> <cs_ecdhe>+ <cs_scsv>?
<cs_len> ::= <byte>{2}
where forall <v> in <cs_vec_psk>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_ecdhe>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_psk_s>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_psk_n>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_ecdhe_s>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_ecdhe_n>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_ecdhe_psk_s>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_ecdhe_psk_n>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_mixed_s>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
where forall <v> in <cs_vec_mixed_n>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<cs_scsv> ::= b'\x00\xff'
<cs_psk> ::= <cs_psk_aes128_gcm_sha256> | <cs_psk_aes256_gcm_sha384> | <cs_psk_aes128_ccm> | <cs_psk_aes256_ccm> | <cs_psk_aes128_ccm_8> | <cs_psk_aes256_ccm_8> | <cs_psk_chacha20> | <cs_psk_aes128_cbc_sha> | <cs_psk_aes256_cbc_sha> | <cs_psk_aes128_cbc_sha256> | <cs_psk_aes256_cbc_sha384>
# NULL encryption with a MAC (RFC 5487; RFC 6347 4.1.2.2: the DTLS NULL cipher is the TLS 1.2 NULL cipher): offered only by <req_ch_init_null_mac>, a server may select one of them
<cs_psk_null> ::= <cs_psk_null_sha> | <cs_psk_null_sha256> | <cs_psk_null_sha384>
<cs_psk_null_sha> ::= b'\x00\x2c'
<cs_psk_null_sha256> ::= b'\x00\xb0'
<cs_psk_null_sha384> ::= b'\x00\xb1'
<cs_psk_aes128_cbc_sha> ::= b'\x00\x8c'
<cs_psk_aes256_cbc_sha> ::= b'\x00\x8d'
<cs_psk_aes128_cbc_sha256> ::= b'\x00\xae'
<cs_psk_aes256_cbc_sha384> ::= b'\x00\xaf'
<cs_psk_aes128_gcm_sha256> ::= b'\x00\xa8'
<cs_psk_aes256_gcm_sha384> ::= b'\x00\xa9'
<cs_psk_aes128_ccm> ::= b'\xc0\xa4'
<cs_psk_aes256_ccm> ::= b'\xc0\xa5'
<cs_psk_aes128_ccm_8> ::= b'\xc0\xa8'
<cs_psk_aes256_ccm_8> ::= b'\xc0\xa9'
<cs_psk_chacha20> ::= b'\xcc\xab'
<cs_ecdhe> ::= <cs_ecdhe_ecdsa_aes128_gcm> | <cs_ecdhe_ecdsa_aes256_gcm> | <cs_ecdhe_ecdsa_aes128_ccm> | <cs_ecdhe_ecdsa_aes256_ccm> | <cs_ecdhe_ecdsa_aes128_ccm_8> | <cs_ecdhe_ecdsa_aes256_ccm_8> | <cs_ecdhe_ecdsa_chacha20> | <cs_ecdhe_rsa_aes128_gcm> | <cs_ecdhe_rsa_aes256_gcm> | <cs_ecdhe_rsa_chacha20> | <cs_ecdhe_ecdsa_aes128_cbc_sha> | <cs_ecdhe_ecdsa_aes256_cbc_sha> | <cs_ecdhe_ecdsa_aes128_cbc_sha256> | <cs_ecdhe_ecdsa_aes256_cbc_sha384> | <cs_ecdhe_rsa_aes128_cbc_sha> | <cs_ecdhe_rsa_aes256_cbc_sha> | <cs_ecdhe_rsa_aes128_cbc_sha256> | <cs_ecdhe_rsa_aes256_cbc_sha384>
<cs_ecdhe_ecdsa_aes128_cbc_sha> ::= b'\xc0\x09'
<cs_ecdhe_ecdsa_aes256_cbc_sha> ::= b'\xc0\x0a'
<cs_ecdhe_ecdsa_aes128_cbc_sha256> ::= b'\xc0\x23'
<cs_ecdhe_ecdsa_aes256_cbc_sha384> ::= b'\xc0\x24'
<cs_ecdhe_rsa_aes128_cbc_sha> ::= b'\xc0\x13'
<cs_ecdhe_rsa_aes256_cbc_sha> ::= b'\xc0\x14'
<cs_ecdhe_rsa_aes128_cbc_sha256> ::= b'\xc0\x27'
<cs_ecdhe_rsa_aes256_cbc_sha384> ::= b'\xc0\x28'
<cs_ecdhe_ecdsa_aes128_gcm> ::= b'\xc0\x2b'
<cs_ecdhe_ecdsa_aes256_gcm> ::= b'\xc0\x2c'
<cs_ecdhe_ecdsa_aes128_ccm> ::= b'\xc0\xac'
<cs_ecdhe_ecdsa_aes128_ccm_8> ::= b'\xc0\xae'
<cs_ecdhe_ecdsa_aes256_ccm> ::= b'\xc0\xad'
<cs_ecdhe_ecdsa_aes256_ccm_8> ::= b'\xc0\xaf'
<cs_ecdhe_ecdsa_chacha20> ::= b'\xcc\xa9'
<cs_ecdhe_rsa_aes128_gcm> ::= b'\xc0\x2f'
<cs_ecdhe_rsa_aes256_gcm> ::= b'\xc0\x30'
<cs_ecdhe_rsa_chacha20> ::= b'\xcc\xa8'
<cs_ecdhe_psk> ::= <cs_ecdhe_psk_aes128_gcm> | <cs_ecdhe_psk_aes256_gcm> | <cs_ecdhe_psk_chacha20> | <cs_ecdhe_psk_aes128_cbc_sha> | <cs_ecdhe_psk_aes256_cbc_sha> | <cs_ecdhe_psk_aes128_cbc_sha256> | <cs_ecdhe_psk_aes256_cbc_sha384>
<cs_ecdhe_psk_aes128_cbc_sha> ::= b'\xc0\x35'
<cs_ecdhe_psk_aes256_cbc_sha> ::= b'\xc0\x36'
<cs_ecdhe_psk_aes128_cbc_sha256> ::= b'\xc0\x37'
<cs_ecdhe_psk_aes256_cbc_sha384> ::= b'\xc0\x38'
<cs_ecdhe_psk_aes128_gcm> ::= b'\xd0\x01'
<cs_ecdhe_psk_aes256_gcm> ::= b'\xd0\x02'
<cs_ecdhe_psk_chacha20> ::= b'\xcc\xac'

# extensions of the ClientHello (RFC 5246 7.4.1.4): each extension at most once, in a fixed order
<ch_extensions> ::= <ch_ext_len> <ext_sni>? <ext_groups>? <ext_point_formats>? <ext_sigalgs>? <ext_reneg>? <ext_ems> <ext_session_ticket>? <ext_etm>? <ext_mfl>? <ext_alpn>? <ext_srtp>? <ext_cid>? <ext_status_request>? <ext_truncated_hmac>? <ext_trusted_ca>? <ext_cert_url>? <ext_client_cert_type>? <ext_server_cert_type>? <ext_generic>?
<ch_extensions_noecc> ::= <ch_ext_len> <ext_sni>? <ext_sigalgs>? <ext_reneg>? <ext_ems> <ext_session_ticket>? <ext_etm>? <ext_mfl>? <ext_alpn>? <ext_srtp>? <ext_cid>? <ext_status_request>? <ext_truncated_hmac>? <ext_trusted_ca>? <ext_cert_url>? <ext_client_cert_type>? <ext_server_cert_type>? <ext_generic>?
<ch_extensions_r> ::= <ch_ext_len> <ext_sni>? <ext_groups>? <ext_point_formats>? <ext_sigalgs>? <ext_reneg> <ext_ems> <ext_session_ticket>? <ext_etm>? <ext_mfl>? <ext_alpn>? <ext_srtp>? <ext_cid>? <ext_status_request>? <ext_truncated_hmac>? <ext_trusted_ca>? <ext_cert_url>? <ext_client_cert_type>? <ext_server_cert_type>? <ext_generic>?
<ch_extensions_noecc_r> ::= <ch_ext_len> <ext_sni>? <ext_sigalgs>? <ext_reneg> <ext_ems> <ext_session_ticket>? <ext_etm>? <ext_mfl>? <ext_alpn>? <ext_srtp>? <ext_cid>? <ext_status_request>? <ext_truncated_hmac>? <ext_trusted_ca>? <ext_cert_url>? <ext_client_cert_type>? <ext_server_cert_type>? <ext_generic>?
where forall <c> in <ch_extensions_r>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_extensions_noecc_r>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ch_ext_len> ::= <byte>{2}
where forall <c> in <ch_extensions>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_extensions_noecc>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)

# renegotiation_info / SCSV (RFC 5746 3.4): the empty extension or the SCSV must be present
<ext_reneg> ::= <ext_type_reneg> b'\x00\x01\x00'
<ext_type_reneg> ::= b'\xff\x01'

<ext_sni> ::= <ext_type_sni> <ext_len> <sni_list_len> <sni_entry>
<sni_entry> ::= <sni_name_type> <sni_name_len> <sni_host>
<ext_type_sni> ::= b'\x00\x00'
<ext_len> ::= <byte>{2}
# RFC 5246 7.4.1.4: Extension = extension_type + opaque extension_data<0..2^16-1>; a type the server does not know is ignored (RFC 5246 7.4.1.4.1 / RFC 8446-style extensibility): sent with an unassigned type and arbitrary data
<ext_generic> ::= <ext_type_generic> <ext_len_g> <ext_data_g>
<ext_type_generic> ::= b'\xfe\x01' | b'\x7f\x7f' | b'\xff\x02'
<ext_len_g> ::= <byte>{2}
<ext_data_g> ::= <byte>*
where forall <e> in <ext_generic>: <e>.<ext_len_g> == be(len(bytes(<e>.<ext_data_g>)), 2)
# RFC 5246 7.4.1.4: there MUST NOT be more than one extension of the same type: two extended_master_secret extensions in one ClientHello
<req_ch_init_ext_dup> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_ext_dup>
where forall <r> in <req_ch_init_ext_dup>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_ext_dup>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_ext_dup>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_ext_dup>)), 3)
<ch_body_ext_dup> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_ext_dup>
<ch_exts_ext_dup> ::= <ch_ext_len> <ext_ems> <ext_reneg> <ext_ems>
where forall <c> in <ch_exts_ext_dup>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<sni_list_len> ::= <byte>{2}
<sni_name_type> ::= b'\x00'
<sni_name_len> ::= <byte>{2}
# the host name is a target resource: the SNI_NAMES setting lists every name the server setup offers, each session picks one
<sni_host> ::= <byte>+ := random.choice(SNI_NAMES).encode()
where forall <e> in <ext_sni>: <e>.<ext_len> == be(len(bytes(<e>)) - 4, 2) and <e>.<sni_list_len> == be(len(bytes(<e>)) - 6, 2)
where forall <e> in <sni_entry>: <e>.<sni_name_len> == be(len(bytes(<e>.<sni_host>)), 2)

# supported groups (RFC 8422 5.1.1): <ext_groups_a> starts with secp256r1, <ext_groups_b> with another group (secp384r1, secp521r1, x25519 each first in some ClientHellos)
<ext_groups> ::= <ext_groups_a> | <ext_groups_b>
<ext_groups_a> ::= <ext_type_groups> <ext_len_g> <groups_len> <group_secp256r1> <group>*
<ext_groups_b> ::= <ext_type_groups> <ext_len_g> <groups_len> <group_np> <group>*
<group_np> ::= <group_secp384r1> | <group_secp521r1> | <group_x25519> | <group_x448>
<ext_type_groups> ::= b'\x00\x0a'
<ext_len_g> ::= <byte>{2}
<groups_len> ::= <byte>{2}
<group> ::= <group_secp256r1> | <group_secp384r1> | <group_secp521r1> | <group_x25519> | <group_x448>
<group_secp256r1> ::= b'\x00\x17'
<group_secp384r1> ::= b'\x00\x18'
<group_secp521r1> ::= b'\x00\x19'
<group_x25519> ::= b'\x00\x1d'
<group_x448> ::= b'\x00\x1e'
where forall <e> in <ext_groups_a>: <e>.<ext_len_g> == be(len(bytes(<e>)) - 4, 2) and <e>.<groups_len> == be(len(bytes(<e>)) - 6, 2)
where forall <e> in <ext_groups_b>: <e>.<ext_len_g> == be(len(bytes(<e>)) - 4, 2) and <e>.<groups_len> == be(len(bytes(<e>)) - 6, 2)

<ext_point_formats> ::= <ext_type_ecpf> b'\x00\x02\x01' <ecpf_uncompressed>
# ECPointFormat (RFC 8422 5.1.2), one nonterminal per value; sent and received lists use the same value rule
<ecpf_uncompressed> ::= b'\x00'
<ecpf_prime> ::= b'\x01'
<ecpf_char2> ::= b'\x02'
<ecpf_other> ::= <ecpf_prime> | <ecpf_char2>
<ecpf_value> ::= <ecpf_uncompressed> | <ecpf_other> | <ecpf_unassigned>
<ecpf_unassigned> ::= r'[\x03-\xff]'
<ext_type_ecpf> ::= b'\x00\x0b'

# supported_signature_algorithms<2..2^16-2> (RFC 5246 7.4.1.4.1): <ext_sigalgs_a> starts with a pair that servers accept, <ext_sigalgs_b> holds only other pairs (the server then has no pair it can use);
# both draw their pairs from the registered hash / signature values (the unassigned values are not sent, see the TODO at <sigalg_pair_c>)
<ext_sigalgs> ::= <ext_sigalgs_a> | <ext_sigalgs_b>
<ext_sigalgs_a> ::= <ext_type_sigalgs> <ext_len_s> <sigalgs_len> <sigalg_good> <sigalg_pair_f>*
<ext_sigalgs_b> ::= <ext_type_sigalgs> <ext_len_s> <sigalgs_len> <sigalg_pair_nogood>+
<sigalg_good> ::= <sa_ecdsa_secp256r1_sha256> | <sa_rsa_pkcs1_sha256> | <sa_ecdsa_secp384r1_sha384> | <sa_rsa_pkcs1_sha384>
<sa_ecdsa_secp384r1_sha384> ::= b'\x05\x03'
<sa_rsa_pkcs1_sha384> ::= b'\x05\x01'
<sigalg_pair_f> ::= <sa_hash_f> <sa_sig_f>
<sa_hash_f> ::= <hash_none> | <sa_hash_c>
<sa_sig_f> ::= <sa_sig_c>
<sigalg_pair_nogood> ::= <sa_hash_ns> <sa_sig_f> | <sa_hash_s> <sa_sig_ns>
<sa_hash_s> ::= <hash_sha256> | <hash_sha384>
<sa_hash_ns> ::= <hash_none> | <hash_md5> | <hash_sha1> | <hash_sha224> | <hash_sha512> | <hash_intrinsic>
<sa_sig_ns> ::= <sig_dsa> | <sig_ed25519> | <sig_ed448>
<ext_type_sigalgs> ::= b'\x00\x0d'
<ext_len_s> ::= <byte>{2}
<sigalgs_len> ::= <byte>{2}
<sa_ecdsa_secp256r1_sha256> ::= b'\x04\x03'
<sa_rsa_pkcs1_sha256> ::= b'\x04\x01'
where forall <e> in <ext_sigalgs_a>: <e>.<ext_len_s> == be(len(bytes(<e>)) - 4, 2) and <e>.<sigalgs_len> == be(len(bytes(<e>)) - 6, 2)
where forall <e> in <ext_sigalgs_b>: <e>.<ext_len_s> == be(len(bytes(<e>)) - 4, 2) and <e>.<sigalgs_len> == be(len(bytes(<e>)) - 6, 2)
# RFC 5246 7.4.1.4.1: the vector is not empty (a ClientHello with an empty supported_signature_algorithms list breaks it)
<req_ch_init_sigalgs_empty> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_sigalgs_empty>
where forall <r> in <req_ch_init_sigalgs_empty>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_sigalgs_empty>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_sigalgs_empty>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_sigalgs_empty>)), 3)
<ch_body_sigalgs_empty> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ecdhe_s> <ch_compression> <ch_exts_sigalgs_empty>
<ch_exts_sigalgs_empty> ::= <ch_ext_len> <ext_groups> <ext_point_formats> <ext_sigalgs_empty> <ext_ems>
where forall <c> in <ch_exts_sigalgs_empty>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_sigalgs_empty> ::= <ext_type_sigalgs> b'\x00\x02\x00\x00'

# RFC 5246 7.4.1.4.1 / 7.4.1.4.1 (anonymous signature algorithm): "anonymous" must not appear in supported_signature_algorithms; this request alone carries it
<req_ch_init_sigalgs_anon> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_sigalgs_anon>
where forall <r> in <req_ch_init_sigalgs_anon>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_sigalgs_anon>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_sigalgs_anon>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_sigalgs_anon>)), 3)
<ch_body_sigalgs_anon> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ecdhe_s> <ch_compression> <ch_exts_sigalgs_anon>
<ch_exts_sigalgs_anon> ::= <ch_ext_len> <ext_groups> <ext_point_formats> <ext_sigalgs_anon> <ext_ems>
where forall <c> in <ch_exts_sigalgs_anon>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_sigalgs_anon> ::= <ext_type_sigalgs> <ext_len_s> <sigalgs_len> <sigalg_good> <sigalg_pair_anon> <sigalg_pair_f>*
<sigalg_pair_anon> ::= <sa_hash_f> <sig_anonymous>
where forall <e> in <ext_sigalgs_anon>: <e>.<ext_len_s> == be(len(bytes(<e>)) - 4, 2) and <e>.<sigalgs_len> == be(len(bytes(<e>)) - 6, 2)

# RFC 7250 4.1: client_certificate_type / server_certificate_type offers that list RawPublicKey (2) next to X.509 (0) (the client holds a key pair and can parse a SubjectPublicKeyInfo);
# the lists with X.509 only are the violating requests <req_ch_init_client_cert_type_x509>, <req_ch_init_server_cert_type_x509>
<ext_client_cert_type> ::= b'\x00\x13\x00\x03\x02\x02\x00' | b'\x00\x13\x00\x03\x02\x00\x02' | b'\x00\x13\x00\x02\x01\x02'
<ext_server_cert_type> ::= b'\x00\x14\x00\x03\x02\x02\x00' | b'\x00\x14\x00\x03\x02\x00\x02' | b'\x00\x14\x00\x02\x01\x02'
# RFC 7250 4.2: the ServerHello carries one CertificateType (X.509 0, OpenPGP 1, RawPublicKey 2, 1609Dot2 3)
<sh_ext_client_cert_type> ::= b'\x00\x13\x00\x01' <cert_type_value>
<sh_ext_server_cert_type> ::= b'\x00\x14\x00\x01' <cert_type_value>
<cert_type_value> ::= b'\x00' | b'\x01' | b'\x02' | b'\x03'

<ext_ems> ::= <ext_type_ems> b'\x00\x00'
<ext_type_ems> ::= b'\x00\x17'
<ext_session_ticket> ::= <ext_type_session_ticket> b'\x00\x00'
<ext_type_session_ticket> ::= b'\x00\x23'
<ext_etm> ::= <ext_type_etm> b'\x00\x00'
<ext_type_etm> ::= b'\x00\x16'
<ext_mfl> ::= <ext_type_mfl> b'\x00\x01' <mfl_value>
<ext_type_mfl> ::= b'\x00\x01'
# MaxFragmentLength (RFC 6066 4): one nonterminal per value, shared by <ext_mfl> and <sh_ext_mfl>
<mfl_value> ::= <mfl_2_9> | <mfl_2_10> | <mfl_2_11> | <mfl_2_12>
<mfl_2_9> ::= b'\x01'
<mfl_2_10> ::= b'\x02'
<mfl_2_11> ::= b'\x03'
<mfl_2_12> ::= b'\x04'
<ext_alpn> ::= <ext_type_alpn> <ext_len_a> <alpn_len> <alpn_proto>+
<ext_type_alpn> ::= b'\x00\x10'
<ext_len_a> ::= <byte>{2}
<alpn_len> ::= <byte>{2}
# ProtocolName (RFC 7301 3.1, IANA registry): one alternative per protocol
<alpn_proto> ::= <alpn_proto_h2> | <alpn_proto_http11>
<alpn_proto_h2> ::= b'\x02h2'
<alpn_proto_http11> ::= b'\x08http/1.1'
where forall <e> in <ext_alpn>: <e>.<ext_len_a> == be(len(bytes(<e>)) - 4, 2) and <e>.<alpn_len> == be(len(bytes(<e>)) - 6, 2)
# use_srtp (RFC 5764 4.1): SRTPProtectionProfiles (one or more profiles) and srtp_mki<0..255>
<ext_srtp> ::= <ext_type_srtp> <ext_len_u> <srtp_profiles_len> <srtp_profile>+ <srtp_mki_len> <srtp_mki>
<ext_len_u> ::= <byte>{2}
<srtp_profiles_len> ::= <byte>{2}
<srtp_mki_len> ::= <byte>
<srtp_mki> ::= <byte>*
where forall <e> in <ext_srtp>: <e>.<ext_len_u> == be(len(bytes(<e>)) - 4, 2) and <e>.<srtp_mki_len> == be(len(bytes(<e>.<srtp_mki>)), 1) and <e>.<srtp_profiles_len> == be(len(bytes(<e>)) - 7 - len(bytes(<e>.<srtp_mki>)), 2)
<ext_type_srtp> ::= b'\x00\x0e'
# RFC 9146 3: the connection_id extension of the ClientHello carries ConnectionId { opaque cid<0..2^8-1> }: a zero-length one (the client is prepared to send with a CID but wants none in the server's records) or a
# non-empty one of 1..255 bytes (the CID the server puts into its records, the tls12_cid format of the server's records). The offered value is recorded by the party class (S.cid_rx).
<ext_cid> ::= <ext_cid_empty> | <ext_cid_nz>
<ext_cid_empty> ::= <ext_type_cid> b'\x00\x01\x00'
<ext_cid_nz> ::= <ext_type_cid> <ext_len_cc> <cid_len_cc> <cid_val_cc>
<ext_len_cc> ::= <byte>{2}
<cid_len_cc> ::= <byte>
<cid_val_cc> ::= <byte>{1,255}
where forall <e> in <ext_cid_nz>: <e>.<ext_len_cc> == be(len(bytes(<e>)) - 4, 2) and <e>.<cid_len_cc> == be(len(bytes(<e>.<cid_val_cc>)), 1)
<ext_type_cid> ::= b'\x00\x36'
# status_request (RFC 6066 8): CertificateStatusRequest = status_type ocsp(1), ResponderID responder_id_list<0..2^16-1> (each a DER-encoded OCSP ResponderID: byKey [2] KeyHash), Extensions request_extensions<0..2^16-1> (empty or the id-pkix-ocsp-nonce
# request extension: a DER OCTET STRING encapsulated in another OCTET STRING, RFC 6960); the two lists are independent: every combination of an empty / non-empty list with empty / nonce request_extensions derives
<ext_status_request> ::= <ext_type_status_request> <ext_len_st> <status_type_ocsp> <rid_list_len> <rid_entries> <sr_exts_len> <sr_exts_part>
<status_type_ocsp> ::= b'\x01'
<ext_len_st> ::= <byte>{2}
<rid_list_len> ::= <byte>{2}
<rid_entries> ::= <rid_entry>*
<rid_entry> ::= b'\x00\x16\xa2\x14\x04\x12' <byte>{18}
<sr_exts_len> ::= <byte>{2}
<sr_exts_part> ::= <sr_nonce>?
<sr_nonce> ::= b'\x30\x19\x30\x17\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02\x04\x0a\x04\x08' <byte>{8}
where forall <e> in <ext_status_request>: <e>.<ext_len_st> == be(len(bytes(<e>)) - 4, 2) and <e>.<rid_list_len> == be(len(bytes(<e>.<rid_entries>)), 2) and <e>.<sr_exts_len> == be(len(bytes(<e>.<sr_exts_part>)), 2)
<ext_type_status_request> ::= b'\x00\x05'
<ext_truncated_hmac> ::= <ext_type_truncated_hmac> b'\x00\x00'
# trusted_ca_keys (RFC 6066 6): TrustedAuthority trusted_authorities_list<0..2^16-1>; one nonterminal per IdentifierType
<ext_trusted_ca> ::= <ext_type_trusted_ca> <ext_len_tc> <tc_list_len> <tc_authority>*
<ext_len_tc> ::= <byte>{2}
<tc_list_len> ::= <byte>{2}
<tc_authority> ::= <tc_pre_agreed> | <tc_key_sha1_hash> | <tc_x509_name> | <tc_cert_sha1_hash>
<tc_pre_agreed> ::= b'\x00'
<tc_key_sha1_hash> ::= b'\x01' <byte>{20}
<tc_x509_name> ::= b'\x02\x00\x0f\x30\x0d\x31\x0b\x30\x09\x06\x03\x55\x04\x06\x13\x02\x55\x53'
<tc_cert_sha1_hash> ::= b'\x03' <byte>{20}
where forall <e> in <ext_trusted_ca>: <e>.<ext_len_tc> == be(len(bytes(<e>)) - 4, 2) and <e>.<tc_list_len> == be(len(bytes(<e>)) - 6, 2)
# client_certificate_url (RFC 6066 5): empty extension_data
<ext_cert_url> ::= <ext_type_cert_url> b'\x00\x00'
<ext_type_truncated_hmac> ::= b'\x00\x04'

# ---- server records (received) ----
<hs_rec_hdr_r> ::= <ct_handshake> <rec_version> <epoch0> <seq48> <rec_len>
<hs_hdr_r> ::= <hs_len> <hs_mseq> <hs_foff0> <hs_flen>
# ServerHelloDone has an empty body: handshake length and fragment length are zero (a literal at the end of the message, see <last_byte>)
<hs_hdr_r0> ::= b'\x00\x00\x00' <hs_mseq> <hs_foff0> b'\x00\x00\x00'
# every received handshake message that the grammar parses whole must be as long as its record and handshake headers say (RFC 5246 7.4, RFC 6347 4.2.2)
where forall <m> in <rsp_hvr>: len_ok(<m>)
where forall <m> in <rsp_sh_psk_whole>: len_ok(<m>)
where forall <m> in <rsp_sh_psk>: chk('C79', <m>)
where forall <m> in <rsp_sh_ecdhe_whole>: len_ok(<m>)
where forall <m> in <rsp_sh_ecdhe>: chk('C79', <m>)
where forall <m> in <rsp_sh_ecdhe_psk_whole>: len_ok(<m>)
where forall <m> in <rsp_sh_ecdhe_psk>: chk('C79', <m>)
where forall <m> in <rsp_ske_hint_whole>: len_ok(<m>)
where forall <m> in <rsp_ske_hint_whole_p>: len_ok(<m>)
where forall <m> in <rsp_ske_ecdhe_whole>: len_ok(<m>) and ske_sig_ok(<m>)
where forall <m> in <rsp_ske_ecdhe_whole_p>: len_ok(<m>) and ske_sig_ok(<m>)
where forall <m> in <rsp_ske_ecdhe_psk_whole>: len_ok(<m>)
where forall <m> in <rsp_ske_ecdhe_psk_whole_p>: len_ok(<m>)
where forall <m> in <rsp_cert_whole>: len_ok(<m>)
where forall <m> in <rsp_cert_whole_p>: len_ok(<m>)
where forall <m> in <rsp_certreq_whole>: len_ok(<m>)
where forall <m> in <rsp_certreq_whole_p>: len_ok(<m>)
where forall <m> in <rsp_nst_whole>: len_ok(<m>)
where forall <m> in <rsp_shd>: len_ok(<m>) and chk('C18', <m>) and chk('C78', <m>) and chk('C80', <m>) and chk('C81', <m>)

# HelloVerifyRequest (RFC 6347 4.2.1)
<rsp_hvr> ::= <hs_rec_hdr_r> <ht_hello_verify_request> <hs_hdr_r> <hvr_version> <hvr_tail>
# RFC 6347 4.2.1: the server MUST use in the HelloVerifyRequest the version it uses in its ServerHello (DTLS 1.2 here); the HelloVerifyRequest with version 1.0 is a
# tolerated deviation of wolfSSL and Mbed TLS (tolerance `hvr_version_10`, TOLERATED setting): <rsp_hvr_v10> derives only if tolerated; server_version is 1.0 and the record version is 1.2 (<rsp_hvr_v10_r12>, wolfSSL, Mbed TLS)
# or 1.0 (<rsp_hvr_v10_r10>: Mbed TLS copies the record version of the ClientHello it answers, <req_ch_epoch0>).
# <rsp_hvr_v10c>: the conforming answer to a ClientHello that itself offered DTLS 1.0 (<req_ch_init_dtls10_aead>): record version and server_version are 1.0; it derives only after such a client, with no tolerance.
# The three derive disjoint messages: <rsp_hvr_v10_r12> has record version 1.2 and the other two 1.0; <rsp_hvr_v10_r10> (tolerated) and <rsp_hvr_v10c> (DTLS 1.0 client) have the same syntax, so their guards exclude each other
# (<rsp_hvr_v10_r10> only if the client did not offer DTLS 1.0): a message never derives twice with both guards true.
<hvr_version> ::= <ver_12>
<rsp_hvr_any> ::= <rsp_hvr> | <rsp_hvr_v10>
<rsp_hvr_v10c> ::= <ct_handshake> <ver_10> <epoch0> <seq48> <rec_len> <ht_hello_verify_request> <hs_hdr_r> <ver_10> <hvr_tail>
where forall <x> in <rsp_hvr_v10c>: client_is_dtls10(<x>)
where forall <m> in <rsp_hvr_v10c>: len_ok(<m>)
where forall <m> in <rsp_hvr_v10c>: chk('C14', <m>)
<rsp_hvr_v10> ::= <rsp_hvr_v10_r12> | <rsp_hvr_v10_r10>
<rsp_hvr_v10_r12> ::= <ct_handshake> <ver_12> <epoch0> <seq48> <rec_len> <ht_hello_verify_request> <hs_hdr_r> <ver_10> <hvr_tail>
<rsp_hvr_v10_r10> ::= <ct_handshake> <ver_10> <epoch0> <seq48> <rec_len> <ht_hello_verify_request> <hs_hdr_r> <ver_10> <hvr_tail>
where forall <x> in <rsp_hvr_v10>: tolerated("hvr_version_10")
<rsp_hvr_frag1> ::= <rsp_hvr_any>  # [PFB-DTLS-T3] see README.md
where forall <x> in <rsp_hvr_frag1>: tolerated("fragment_answered_as_message")  # [PFB-DTLS-T3] see README.md
<rsp_alert_frag1> ::= <rsp_alert_handshake_failure>  # [PFB-DTLS-T3] see README.md
where forall <x> in <rsp_alert_frag1>: tolerated("fragment_answered_as_message")  # [PFB-DTLS-T3] see README.md
where forall <x> in <rsp_hvr_v10_r10>: not client_is_dtls10(<x>)
where forall <m> in <rsp_hvr_v10>: len_ok(<m>)
where forall <m> in <rsp_hvr_v10>: chk('C14', <m>)
# The last byte of every received message is a literal-terminal alternative (<last_byte>): Fandango's incremental parser keeps a message open ('waited for more data', 0.15 s per reply) when its last byte is
# matched by a regex terminal such as <byte> (a flaw of the regex partial match at the end of the input); a literal alternative closes the message at its end. The repetitions before it stop one byte earlier.
<last_byte> ::= b'\x00' | b'\x01' | b'\x02' | b'\x03' | b'\x04' | b'\x05' | b'\x06' | b'\x07' | b'\x08' | b'\x09' | b'\x0a' | b'\x0b' | b'\x0c' | b'\x0d' | b'\x0e' | b'\x0f' | b'\x10' | b'\x11' | b'\x12' | b'\x13' | b'\x14' | b'\x15' | b'\x16' | b'\x17' | b'\x18' | b'\x19' | b'\x1a' | b'\x1b' | b'\x1c' | b'\x1d' | b'\x1e' | b'\x1f' | b'\x20' | b'\x21' | b'\x22' | b'\x23' | b'\x24' | b'\x25' | b'\x26' | b'\x27' | b'\x28' | b'\x29' | b'\x2a' | b'\x2b' | b'\x2c' | b'\x2d' | b'\x2e' | b'\x2f' | b'\x30' | b'\x31' | b'\x32' | b'\x33' | b'\x34' | b'\x35' | b'\x36' | b'\x37' | b'\x38' | b'\x39' | b'\x3a' | b'\x3b' | b'\x3c' | b'\x3d' | b'\x3e' | b'\x3f' | b'\x40' | b'\x41' | b'\x42' | b'\x43' | b'\x44' | b'\x45' | b'\x46' | b'\x47' | b'\x48' | b'\x49' | b'\x4a' | b'\x4b' | b'\x4c' | b'\x4d' | b'\x4e' | b'\x4f' | b'\x50' | b'\x51' | b'\x52' | b'\x53' | b'\x54' | b'\x55' | b'\x56' | b'\x57' | b'\x58' | b'\x59' | b'\x5a' | b'\x5b' | b'\x5c' | b'\x5d' | b'\x5e' | b'\x5f' | b'\x60' | b'\x61' | b'\x62' | b'\x63' | b'\x64' | b'\x65' | b'\x66' | b'\x67' | b'\x68' | b'\x69' | b'\x6a' | b'\x6b' | b'\x6c' | b'\x6d' | b'\x6e' | b'\x6f' | b'\x70' | b'\x71' | b'\x72' | b'\x73' | b'\x74' | b'\x75' | b'\x76' | b'\x77' | b'\x78' | b'\x79' | b'\x7a' | b'\x7b' | b'\x7c' | b'\x7d' | b'\x7e' | b'\x7f' | b'\x80' | b'\x81' | b'\x82' | b'\x83' | b'\x84' | b'\x85' | b'\x86' | b'\x87' | b'\x88' | b'\x89' | b'\x8a' | b'\x8b' | b'\x8c' | b'\x8d' | b'\x8e' | b'\x8f' | b'\x90' | b'\x91' | b'\x92' | b'\x93' | b'\x94' | b'\x95' | b'\x96' | b'\x97' | b'\x98' | b'\x99' | b'\x9a' | b'\x9b' | b'\x9c' | b'\x9d' | b'\x9e' | b'\x9f' | b'\xa0' | b'\xa1' | b'\xa2' | b'\xa3' | b'\xa4' | b'\xa5' | b'\xa6' | b'\xa7' | b'\xa8' | b'\xa9' | b'\xaa' | b'\xab' | b'\xac' | b'\xad' | b'\xae' | b'\xaf' | b'\xb0' | b'\xb1' | b'\xb2' | b'\xb3' | b'\xb4' | b'\xb5' | b'\xb6' | b'\xb7' | b'\xb8' | b'\xb9' | b'\xba' | b'\xbb' | b'\xbc' | b'\xbd' | b'\xbe' | b'\xbf' | b'\xc0' | b'\xc1' | b'\xc2' | b'\xc3' | b'\xc4' | b'\xc5' | b'\xc6' | b'\xc7' | b'\xc8' | b'\xc9' | b'\xca' | b'\xcb' | b'\xcc' | b'\xcd' | b'\xce' | b'\xcf' | b'\xd0' | b'\xd1' | b'\xd2' | b'\xd3' | b'\xd4' | b'\xd5' | b'\xd6' | b'\xd7' | b'\xd8' | b'\xd9' | b'\xda' | b'\xdb' | b'\xdc' | b'\xdd' | b'\xde' | b'\xdf' | b'\xe0' | b'\xe1' | b'\xe2' | b'\xe3' | b'\xe4' | b'\xe5' | b'\xe6' | b'\xe7' | b'\xe8' | b'\xe9' | b'\xea' | b'\xeb' | b'\xec' | b'\xed' | b'\xee' | b'\xef' | b'\xf0' | b'\xf1' | b'\xf2' | b'\xf3' | b'\xf4' | b'\xf5' | b'\xf6' | b'\xf7' | b'\xf8' | b'\xf9' | b'\xfa' | b'\xfb' | b'\xfc' | b'\xfd' | b'\xfe' | b'\xff'
<hvr_tail> ::= <hvr_cookie_zero> | <hvr_cookie_len_nz> <byte>{minus(<hvr_cookie_len_nz>, 1)} <last_byte>
<hvr_cookie_zero> ::= b'\x00'
<hvr_cookie_len_nz> ::= r'[\x01-\xff]'
# RFC 6347 4.2.1: the record sequence number of the HelloVerifyRequest is that of the ClientHello it answers
where forall <m> in <rsp_hvr>: chk('C14', <m>)

# ServerHello (RFC 5246 7.4.1.3): version random session_id cipher_suite compression [extensions]
# RFC 6347 4.2.3: a ServerHello fragmented over several records: the first fragment (offset 0) holds at least version, random, session_id and cipher suite (the suite fixes the flight), the continuations are the <rsp_sh_*_cont> of any offset (<rsp_sh_*_frags>); only for the forms without connection_id / client_certificate_url echo (their kind follows from the extension block, which may lie in a later fragment) and for a session_id of length 0 or 32
<sh_sid_len_zero> ::= b'\x00'
<sh_sid_len_full> ::= b'\x20'
<rsp_sh_psk> ::= <Server:rsp_sh_psk_whole> | <Server:rsp_sh_psk_frags>
<rsp_sh_psk_whole> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_psk> | <cs_psk_null> | <cs_aria_psk>) <comp_sel> <sh_exts>{sh_ext_count(<hs_flen>)}  # [PFB-DTLS-C2] see README.md
<rsp_sh_psk_first> ::= <rsp_sh_psk_first0> | <rsp_sh_psk_first32>
<rsp_sh_psk_first0> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_zero> (<cs_psk> | <cs_psk_null> | <cs_aria_psk>) <byte>{minus(<hs_flen>, 37)}
<rsp_sh_psk_first32> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_full> <byte>{32} (<cs_psk> | <cs_psk_null> | <cs_aria_psk>) <byte>{minus(<hs_flen>, 69)}
# RFC 6347 4.2.3: a ServerHello fragmented over several records: the first fragment (offset 0) holds at least version, random, session_id and cipher suite (the suite fixes the flight), the continuations are the <rsp_sh_*_cont> of any offset (<rsp_sh_*_frags>); only for the forms without connection_id / client_certificate_url echo (their kind follows from the extension block, which may lie in a later fragment) and for a session_id of length 0 or 32
<rsp_sh_ecdhe> ::= <Server:rsp_sh_ecdhe_whole> | <Server:rsp_sh_ecdhe_frags>
<rsp_sh_ecdhe_whole> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_ecdhe> | <cs_ecdhe_null> | <cs_aria_ecdhe>) <comp_sel> <sh_exts_nocu>{sh_ext_count(<hs_flen>)}  # [PFB-DTLS-C2] see README.md
<rsp_sh_ecdhe_first> ::= <rsp_sh_ecdhe_first0> | <rsp_sh_ecdhe_first32>
<rsp_sh_ecdhe_first0> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_zero> (<cs_ecdhe> | <cs_ecdhe_null> | <cs_aria_ecdhe>) <byte>{minus(<hs_flen>, 37)}
<rsp_sh_ecdhe_first32> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_full> <byte>{32} (<cs_ecdhe> | <cs_ecdhe_null> | <cs_aria_ecdhe>) <byte>{minus(<hs_flen>, 69)}
# RFC 6347 4.2.3: a ServerHello fragmented over several records: the first fragment (offset 0) holds at least version, random, session_id and cipher suite (the suite fixes the flight), the continuations are the <rsp_sh_*_cont> of any offset (<rsp_sh_*_frags>); only for the forms without connection_id / client_certificate_url echo (their kind follows from the extension block, which may lie in a later fragment) and for a session_id of length 0 or 32
<rsp_sh_ecdhe_psk> ::= <Server:rsp_sh_ecdhe_psk_whole> | <Server:rsp_sh_ecdhe_psk_frags>
<rsp_sh_ecdhe_psk_whole> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_ecdhe_psk> | <cs_ecdhe_psk_null> | <cs_aria_ecdhe_psk>) <comp_sel> <sh_exts>{sh_ext_count(<hs_flen>)}  # [PFB-DTLS-C2] see README.md
<rsp_sh_ecdhe_psk_first> ::= <rsp_sh_ecdhe_psk_first0> | <rsp_sh_ecdhe_psk_first32>
<rsp_sh_ecdhe_psk_first0> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_zero> (<cs_ecdhe_psk> | <cs_ecdhe_psk_null> | <cs_aria_ecdhe_psk>) <byte>{minus(<hs_flen>, 37)}
<rsp_sh_ecdhe_psk_first32> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <ver_12> <sh_random> <sh_sid_len_full> <byte>{32} (<cs_ecdhe_psk> | <cs_ecdhe_psk_null> | <cs_aria_ecdhe_psk>) <byte>{minus(<hs_flen>, 69)}
<sh_head> ::= <ver_12> <sh_random> <sh_sid_len> <byte>{n(<sh_sid_len>)}
<sh_random> ::= <byte>{32}
<sh_sid_len> ::= r'[\x00-\x20]'
# the selected compression method: any method the ClientHello offered (RFC 5246 7.4.1.3; checked by chk C65c); only null is derivable by the session
<comp_sel> ::= <cm_null> | <cm_deflate> | <cm_other>
# requirements on the ServerHello that the party class evaluated when it observed the message (the client knows what its ClientHello offered)
where forall <m> in <rsp_sh_psk>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
where forall <m> in <rsp_sh_ecdhe>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
where forall <m> in <rsp_sh_ecdhe_psk>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
# extensions (RFC 5246 7.4.1.4): extension_type, extension_data<0..2^16-1>; the order is free, each type once (C173, checked above).
# Each known extension has its own data format; signature_algorithms is not derivable (a ServerHello must not contain it, RFC 5246 7.4.1.4.1).
<sh_exts> ::= <sh_exts_len> <sh_ext>*
<sh_exts_len> ::= <byte>{2}
where forall <m> in <sh_exts>: <m>.<sh_exts_len> == be(len(bytes(<m>)) - 2, 2)
<sh_ext> ::= <sh_ext_ems> | <sh_ext_reneg> | <sh_ext_ticket> | <sh_ext_etm> | <sh_ext_trunc> | <sh_ext_status> | <sh_ext_sni> | <sh_ext_cert_url> | <sh_ext_trusted_ca> | <sh_ext_mfl> | <sh_ext_srtp> | <sh_ext_alpn> | <sh_ext_ecpf> | <sh_ext_cid> | <sh_ext_client_cert_type> | <sh_ext_server_cert_type> | <sh_ext_other>
# RFC 6066 5: the ServerHello that echoes client_certificate_url (an empty extension) and the one that does not; the CertificateURL exchanges are reachable only after the echo
<sh_ext_nocu> ::= <sh_ext_ems> | <sh_ext_reneg> | <sh_ext_ticket> | <sh_ext_etm> | <sh_ext_trunc> | <sh_ext_status> | <sh_ext_sni> | <sh_ext_trusted_ca> | <sh_ext_mfl> | <sh_ext_srtp> | <sh_ext_alpn> | <sh_ext_ecpf> | <sh_ext_cid> | <sh_ext_client_cert_type> | <sh_ext_server_cert_type> | <sh_ext_other>
<sh_exts_nocu> ::= <sh_exts_len> <sh_ext_nocu>*
<sh_exts_cu> ::= <sh_exts_len> <sh_ext_nocu>* <sh_ext_cert_url> <sh_ext_nocu>*
where forall <m> in <sh_exts_nocu>: <m>.<sh_exts_len> == be(len(bytes(<m>)) - 2, 2)
where forall <m> in <sh_exts_cu>: <m>.<sh_exts_len> == be(len(bytes(<m>)) - 2, 2)
<rsp_sh_ecdhe_cu> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_ecdhe> | <cs_ecdhe_null> | <cs_aria_ecdhe>) <comp_sel> <sh_exts_cu>
where forall <m> in <rsp_sh_ecdhe_cu>: len_ok(<m>) and chk('C79', <m>)
where forall <m> in <rsp_sh_ecdhe_cu>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
<flight_ecdhe_cu> ::= <Server:rsp_sh_ecdhe_cu> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <Server:rsp_shd>
<flight_ecdhe_cr_cu> ::= <Server:rsp_sh_ecdhe_cu> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <rsp_certreq> <Server:rsp_shd>
<sh_exts_cid> ::= <sh_exts_len> <sh_ext>* <sh_ext_cid_nz> <sh_ext>*
where forall <m> in <sh_exts_cid>: <m>.<sh_exts_len> == be(len(bytes(<m>)) - 2, 2)
<rsp_sh_psk_cid> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_psk> | <cs_psk_null> | <cs_aria_psk>) <comp_sel> <sh_exts_cid>
<rsp_sh_ecdhe_cid> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_ecdhe> | <cs_ecdhe_null> | <cs_aria_ecdhe>) <comp_sel> <sh_exts_cid>
<rsp_sh_ecdhe_psk_cid> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_hdr_r> <sh_head> (<cs_ecdhe_psk> | <cs_ecdhe_psk_null> | <cs_aria_ecdhe_psk>) <comp_sel> <sh_exts_cid>
where forall <m> in <rsp_sh_psk_cid>: len_ok(<m>) and chk('C79', <m>)
where forall <m> in <rsp_sh_psk_cid>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
where forall <m> in <rsp_sh_ecdhe_cid>: len_ok(<m>) and chk('C79', <m>)
where forall <m> in <rsp_sh_ecdhe_cid>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
where forall <m> in <rsp_sh_ecdhe_psk_cid>: len_ok(<m>) and chk('C79', <m>)
where forall <m> in <rsp_sh_ecdhe_psk_cid>: chk('C13', <m>) and chk('C15', <m>) and chk('C36', <m>) and chk('C37', <m>) and chk('C50', <m>) and chk('C70', <m>) and chk('C99', <m>) and chk('C62', <m>) and chk('C64', <m>) and chk('C65c', <m>) and chk('C122', <m>) and chk('C172', <m>) and chk('C173', <m>) and chk('C94', <m>) and chk('C84', <m>)
<flight_psk_cid> ::= <Server:rsp_sh_psk_cid> <rsp_ske_hint>? <Server:rsp_shd>
<flight_ecdhe_cid> ::= <Server:rsp_sh_ecdhe_cid> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <Server:rsp_shd>
<flight_ecdhe_cr_cid> ::= <Server:rsp_sh_ecdhe_cid> <rsp_cert> <rsp_certstatus>? <rsp_ske_ecdhe> <rsp_certreq> <Server:rsp_shd>
<flight_ecdhe_psk_cid> ::= <Server:rsp_sh_ecdhe_psk_cid> <rsp_ske_ecdhe_psk> <Server:rsp_shd>
<sh_ext_ems> ::= <ext_type_ems> b'\x00\x00'
<sh_ext_reneg> ::= <ext_type_reneg> b'\x00\x01\x00'
<sh_ext_ticket> ::= <ext_type_session_ticket> b'\x00\x00'
<sh_ext_etm> ::= <ext_type_etm> b'\x00\x00'
<sh_ext_trunc> ::= <ext_type_truncated_hmac> b'\x00\x00'
<sh_ext_status> ::= <ext_type_status_request> b'\x00\x00'
<sh_ext_sni> ::= <ext_type_sni> b'\x00\x00'
<sh_ext_cert_url> ::= <ext_type_cert_url> b'\x00\x00'
<sh_ext_trusted_ca> ::= <ext_type_trusted_ca> b'\x00\x00'
<ext_type_cert_url> ::= b'\x00\x02'
<ext_type_trusted_ca> ::= b'\x00\x03'
<sh_ext_mfl> ::= <ext_type_mfl> b'\x00\x01' <mfl_value>
# use_srtp (RFC 5764 4.1.1): exactly one SRTPProtectionProfile and the srtp_mki (empty or the client's)
where forall <e> in <sh_ext_srtp>: <e>.<ext_len_u> == be(len(bytes(<e>)) - 4, 2)
<sh_ext_srtp> ::= <ext_type_srtp> <ext_len_u> b'\x00\x02' <srtp_profile> <srtp_mki_len> <byte>{n(<srtp_mki_len>)}
<srtp_profile> ::= <srtp_aes128_cm_sha1_80> | <srtp_aes128_cm_sha1_32> | <srtp_null_sha1_80> | <srtp_null_sha1_32>
<srtp_aes128_cm_sha1_80> ::= b'\x00\x01'
<srtp_aes128_cm_sha1_32> ::= b'\x00\x02'
<srtp_null_sha1_80> ::= b'\x00\x05'
<srtp_null_sha1_32> ::= b'\x00\x06'
# ALPN (RFC 7301 3.1): exactly one non-empty ProtocolName
<sh_ext_alpn> ::= <ext_type_alpn> <ext_len_a> <alpn_len> <alpn_name_len_r> <byte>{n(<alpn_name_len_r>)}
<alpn_name_len_r> ::= r'[\x01-\xff]'
where forall <e> in <sh_ext_alpn>: <e>.<ext_len_a> == be(len(bytes(<e>)) - 4, 2) and <e>.<alpn_len> == be(len(bytes(<e>)) - 6, 2)
# ec_point_formats (RFC 8422 5.2): ECPointFormat ec_point_format_list<1..2^8-1>, must contain uncompressed (0)
<sh_ext_ecpf> ::= <ext_type_ecpf> <ext_len_p> <ecpf_len> <ecpf_value>{n(<ecpf_len>)}
<ext_len_p> ::= <byte>{2}
<ecpf_len> ::= r'[\x01-\xff]'
where forall <e> in <sh_ext_ecpf>: <e>.<ext_len_p> == be(len(bytes(<e>)) - 4, 2)
# connection_id (RFC 9146 3): opaque connection_id<0..2^8-1>
# the ServerHello's connection_id: a zero-length one (the client puts no CID into its records, RFC 6347 format) in <sh_ext_cid>, a non-empty one in <sh_ext_cid_nz>;
# the ServerHello with a non-empty connection id is its own message (<rsp_sh_psk_cid>, <rsp_sh_ecdhe_cid>, <rsp_sh_ecdhe_psk_cid>) and leads to the states with the suffix _cid, in which every record the client protects is a tls12_cid record
<sh_ext_cid> ::= <ext_type_cid> b'\x00\x01' <cid_len_zero>
<cid_len_zero> ::= b'\x00'
<sh_ext_cid_nz> ::= <ext_type_cid> <ext_len_c> <cid_len_nz> <byte>{n(<cid_len_nz>)}
<ext_len_c> ::= <byte>{2}
<cid_len_nz> ::= r'[\x01-\xff]'
where forall <e> in <sh_ext_cid_nz>: <e>.<ext_len_c> == be(len(bytes(<e>)) - 4, 2)
# any other extension (generic fallback for extensions or versions the spec files leave out): not the types above and not signature_algorithms (0x000d)
<sh_ext_other> ::= <ext_type_other> <ext_len_o> <byte>{n(<ext_len_o>)}
<ext_len_o> ::= <byte>{2}
<ext_type_other> ::= b'\x00' r'[\x06-\x0a\x0c\x0f\x11\x12\x15\x18-\x22\x24-\x35\x37-\xff]' | r'[\x01-\x13\x18-\xfe]' <byte> | b'\xff' r'[\x00\x02-\xff]'

# PSK identity hint (RFC 4279 2)
# RFC 6347 4.2.3: a PSK-hint / ECDHE_PSK ServerKeyExchange may be fragmented like every handshake message (first fragment + continuations)
<rsp_ske_hint> ::= <Server:rsp_ske_hint_whole> | <Server:rsp_ske_hint_whole_p> | <Server:rsp_ske_frags>
<rsp_ske_hint_whole> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <hs_hdr_r> <hint_tail>
<rsp_ske_hint_whole_p> ::= <ht_server_key_exchange> <hs_hdr_r> <hint_tail>
<hint_len> ::= <byte>{2}
<hint_tail> ::= <hint_len_z> | <hint_len_nz> <byte>{minus(<hint_len_nz>, 1)} <last_byte>
<hint_len_z> ::= b'\x00\x00'
<hint_len_nz> ::= b'\x00' r'[\x01-\xff]' | r'[\x01-\xff]' <byte>
# ECDHE ServerKeyExchange (RFC 8422 5.4): ServerECDHParams (named_curve) + SignatureAndHashAlgorithm + signature<0..2^16-1> (zero length <sig_len_z>, or <sig_len_nz> with the bytes).
# The signature bytes are counted from the fragment length of the header (sig_rest): the message ends where its header says, so a first fragment (whose body is cut inside the point) never parses as the whole message over the following records (RFC 6347 4.2.3);
# ske_sig_ok compares the signature length field with the bytes of the message.
<rsp_ske_ecdhe> ::= <Server:rsp_ske_ecdhe_whole> | <Server:rsp_ske_ecdhe_whole_p> | <Server:rsp_ske_frags>
<rsp_ske_ecdhe_whole> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <ske_pre> <byte>{n(<ec_pt_len_r>)} <sigalg_pair> (<sig_len_z> | <sig_len_nz> <byte>{sig_rest(<ske_pre>)} <last_byte>)
<rsp_ske_ecdhe_whole_p> ::= <ht_server_key_exchange> <ske_pre> <byte>{n(<ec_pt_len_r>)} <sigalg_pair> (<sig_len_z> | <sig_len_nz> <byte>{sig_rest(<ske_pre>)} <last_byte>)
<rsp_ske_first> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <hs_hdr_r> <byte>{minus(<hs_flen>, 1)} <last_byte>
<ske_pre> ::= <hs_hdr_r> <curve_type_named> <named_curve> <ec_pt_len_r>
<curve_type_named> ::= b'\x03'
<named_curve> ::= <group_secp256r1> | <group_secp384r1> | <group_secp521r1> | <group_x25519> | <group_x448>
<ec_pt_len_r> ::= r'[\x01-\xff]'
<sig_len_z> ::= b'\x00\x00'
<sig_len_nz> ::= b'\x00' r'[\x01-\xff]' | r'[\x01-\xff]' <byte>
where forall <m> in <rsp_ske_ecdhe>: chk('C120', <m>) and chk('C130', <m>) and chk('C185', <m>) and chk('C129', <m>) and chk('C112', <m>) and chk('C127', <m>) and chk('C186', <m>)
# ECDHE_PSK ServerKeyExchange (RFC 5489 2): psk_identity_hint + ServerECDHParams (no signature)
<rsp_ske_ecdhe_psk> ::= <Server:rsp_ske_ecdhe_psk_whole> | <Server:rsp_ske_ecdhe_psk_whole_p> | <Server:rsp_ske_frags>
<rsp_ske_ecdhe_psk_whole> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <hs_hdr_r> <hint_len> <byte>{n(<hint_len>)} <curve_type_named> <named_curve> <ec_tail>
<rsp_ske_ecdhe_psk_whole_p> ::= <ht_server_key_exchange> <hs_hdr_r> <hint_len> <byte>{n(<hint_len>)} <curve_type_named> <named_curve> <ec_tail>
<ec_tail> ::= <ec_pt_len_r> <byte>{minus(<ec_pt_len_r>, 1)} <last_byte>
where forall <m> in <rsp_ske_ecdhe_psk>: chk('C120', <m>) and chk('C130', <m>)
# Certificate (RFC 5246 7.4.2): certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1>; a fragmented Certificate is checked from its last fragment
<rsp_cert> ::= <Server:rsp_cert_whole> | <Server:rsp_cert_whole_p> | <Server:rsp_cert_frags>
<rsp_cert_whole> ::= <hs_rec_hdr_r> <ht_certificate> <hs_hdr_r> <cert_list_len> <cert_entry>*
<rsp_cert_whole_p> ::= <ht_certificate> <hs_hdr_r> <cert_list_len> <cert_entry>*
<cert_list_len> ::= <byte>{3}
<cert_entry> ::= <cert_der_len> <byte>{minus(<cert_der_len>, 1)} <last_byte>
<cert_der_len> ::= b'\x00' <byte>{2}
<rsp_cert_first> ::= <hs_rec_hdr_r> <ht_certificate> <hs_hdr_r> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_cert>: chk('C179', <m>) and chk('C180', <m>) and chk('C181', <m>) and chk('C182', <m>) and chk('C126', <m>) and chk('C184', <m>) and chk('C73', <m>) and chk('C82', <m>)
# CertificateStatus (RFC 6066 8): status_type ocsp(1), opaque OCSPResponse<1..2^24-1>; only if the ClientHello and the ServerHello carried status_request (C109 C110)
<rsp_certstatus> ::= <Server:rsp_certstatus_whole> | <Server:rsp_certstatus_whole_p> | <Server:rsp_certstatus_frags>
<rsp_certstatus_whole> ::= <hs_rec_hdr_r> <ht_certificate_status> <hs_hdr_r> <cs_status_type> <cs_tail>
<rsp_certstatus_whole_p> ::= <ht_certificate_status> <hs_hdr_r> <cs_status_type> <cs_tail>
<rsp_certstatus_first> ::= <hs_rec_hdr_r> <ht_certificate_status> <hs_hdr_r> <byte>{minus(<hs_flen>, 1)} <last_byte>
<ht_certificate_status> ::= b'\x16'
<cs_status_type> ::= b'\x01'
<cs_tail> ::= <cs_resp_len_nz> <byte>{minus(<cs_resp_len_nz>, 1)} <last_byte>
<cs_resp_len_nz> ::= b'\x00\x00' r'[\x01-\xff]' | b'\x00' r'[\x01-\xff]' <byte> | r'[\x01-\xff]' <byte>{2}
where forall <m> in <rsp_certstatus>: chk('C109', <m>) and chk('C110', <m>)
where forall <m> in <rsp_certstatus_whole>: len_ok(<m>)
where forall <m> in <rsp_certstatus_whole_p>: len_ok(<m>)
# CertificateRequest (RFC 5246 7.4.4): certificate_types<1..2^8-1>, supported_signature_algorithms<2^16-1>, certificate_authorities<0..2^16-1>
<rsp_certreq> ::= <Server:rsp_certreq_whole> | <Server:rsp_certreq_whole_p> | <Server:rsp_certreq_frags>
<rsp_certreq_whole> ::= <hs_rec_hdr_r> <ht_certificate_request> <hs_hdr_r> <crt_len> <crt_type>{n(<crt_len>)} <csa_len> <sigalg_pair>{half(<csa_len>)} <ca_tail>
<rsp_certreq_whole_p> ::= <ht_certificate_request> <hs_hdr_r> <crt_len> <crt_type>{n(<crt_len>)} <csa_len> <sigalg_pair>{half(<csa_len>)} <ca_tail>
<rsp_certreq_first> ::= <hs_rec_hdr_r> <ht_certificate_request> <hs_hdr_r> <byte>{minus(<hs_flen>, 1)} <last_byte>
<crt_len> ::= r'[\x01-\xff]'
<csa_len> ::= <byte>{2}
<ca_tail> ::= <ca_len_z> | <ca_len_nz> <byte>{minus(<ca_len_nz>, 1)} <last_byte>
<ca_len_z> ::= b'\x00\x00'
<ca_len_nz> ::= b'\x00' r'[\x01-\xff]' | r'[\x01-\xff]' <byte>
<crt_type> ::= <crt_rsa_sign> | <crt_dss_sign> | <crt_rsa_fixed_dh> | <crt_dss_fixed_dh> | <crt_ecdsa_sign> | <crt_other>
<crt_rsa_sign> ::= b'\x01'
<crt_dss_sign> ::= b'\x02'
<crt_rsa_fixed_dh> ::= b'\x03'
<crt_dss_fixed_dh> ::= b'\x04'
<crt_ecdsa_sign> ::= b'\x40'
<crt_other> ::= r'[\x00\x05-\x3f\x41-\xff]'
# SignatureAndHashAlgorithm (RFC 5246 7.4.1.4.1, RFC 8422 5.10): HashAlgorithm and SignatureAlgorithm, one nonterminal per value
<sigalg_pair> ::= <sa_hash> <sa_sig>
# sent signature_algorithms entries: the registered hash and signature values of the shared rule (the unassigned values `<hash_other>`/`<sig_other>`, `none` and `anonymous` are not offered)
# TODO: RFC 5246 7.4.1.4.1 unassigned HashAlgorithm / SignatureAlgorithm values: not sent (a regex class above 0x7f generates multi-byte UTF-8 in Fandango, a fixed length field would be wrong); nearest <sigalg_pair_c>.
<sigalg_pair_c> ::= <sa_hash_c> <sa_sig_c>
<sa_hash_c> ::= <hash_md5> | <hash_sha1> | <hash_sha224> | <hash_sha256> | <hash_sha384> | <hash_sha512> | <hash_intrinsic>
<sa_sig_c> ::= <sig_rsa> | <sig_dsa> | <sig_ecdsa> | <sig_ed25519> | <sig_ed448>
<sa_hash> ::= <hash_none> | <hash_md5> | <hash_sha1> | <hash_sha224> | <hash_sha256> | <hash_sha384> | <hash_sha512> | <hash_intrinsic> | <hash_other>
<hash_none> ::= b'\x00'
<hash_md5> ::= b'\x01'
<hash_sha1> ::= b'\x02'
<hash_sha224> ::= b'\x03'
<hash_sha256> ::= b'\x04'
<hash_sha384> ::= b'\x05'
<hash_sha512> ::= b'\x06'
<hash_intrinsic> ::= b'\x08'
<hash_other> ::= r'[\x07\x09-\xff]'
<sa_sig> ::= <sig_anonymous> | <sig_rsa> | <sig_dsa> | <sig_ecdsa> | <sig_ed25519> | <sig_ed448> | <sig_other>
<sig_anonymous> ::= b'\x00'
<sig_rsa> ::= b'\x01'
<sig_dsa> ::= b'\x02'
<sig_ecdsa> ::= b'\x03'
<sig_ed25519> ::= b'\x07'
<sig_ed448> ::= b'\x08'
<sig_other> ::= r'[\x04-\x06\x09-\xff]'
<rsp_shd> ::= <rsp_shd_whole> | <rsp_shd_p>
<rsp_shd_whole> ::= <hs_rec_hdr_r> <ht_server_hello_done> <hs_hdr_r0>
<rsp_shd_p> ::= <ht_server_hello_done> <hs_hdr_r0>
# RFC 6347 4.2.1: the record sequence numbers of the server's flight increment normally
where forall <m> in <rsp_shd>: chk('C16', <m>)
# NewSessionTicket (RFC 5077 3.3): ticket_lifetime_hint, opaque ticket<0..2^16-1>
<rsp_nst> ::= <Server:rsp_nst_whole> | <Server:rsp_nst_frags>
<rsp_nst_whole> ::= <hs_rec_hdr_r> <ht_new_session_ticket> <hs_hdr_r> <nst_lifetime> <nst_tail>
<nst_lifetime> ::= <byte>{4}
<nst_tail> ::= <nst_len_z> | <nst_len_nz> <byte>{minus(<nst_len_nz>, 1)} <last_byte>
<nst_len_z> ::= b'\x00\x00'
<nst_len_nz> ::= b'\x00' r'[\x01-\xff]' | r'[\x01-\xff]' <byte>
<rsp_nst_first> ::= <hs_rec_hdr_r> <ht_new_session_ticket> <hs_hdr_r> <byte>{minus(<hs_flen>, 1)} <last_byte>
# further fragments of a fragmented handshake message (RFC 6347 4.2.3)
# RFC 6347 4.2.3: a handshake message in fragments (contiguous ranges of its body): a receiver accepts them at any offset, in any order, duplicated or overlapping (the party class reassembles them, S._server_hs: coverage per byte,
# chk('C18') requires every fragment to stay within the message and the fragments of every message of the flight to cover it). One group per message type: the fragments of one message are contiguous in the flight (the type byte
# separates the messages); a group has at least two fragments (a single fragment that covers the message is the whole message). <..._cont>: a fragment with a non-zero offset, <..._any>: any offset, <..._first>: offset 0.
<hs_foff_any> ::= <byte>{3}
<rsp_sh_cont> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_sh_any> ::= <hs_rec_hdr_r> <ht_server_hello> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_sh_cont>: chk('C18', <m>)
where forall <m> in <rsp_sh_any>: chk('C18', <m>)
<rsp_sh_psk_frags> ::= <rsp_sh_cont>+ <rsp_sh_psk_first> <rsp_sh_any>* | <rsp_sh_psk_first> <rsp_sh_any>+
<rsp_sh_ecdhe_frags> ::= <rsp_sh_cont>+ <rsp_sh_ecdhe_first> <rsp_sh_any>* | <rsp_sh_ecdhe_first> <rsp_sh_any>+
<rsp_sh_ecdhe_psk_frags> ::= <rsp_sh_cont>+ <rsp_sh_ecdhe_psk_first> <rsp_sh_any>* | <rsp_sh_ecdhe_psk_first> <rsp_sh_any>+
<rsp_ske_cont> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_ske_any> ::= <hs_rec_hdr_r> <ht_server_key_exchange> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_ske_cont>: chk('C18', <m>)
where forall <m> in <rsp_ske_any>: chk('C18', <m>)
<rsp_cert_cont> ::= <hs_rec_hdr_r> <ht_certificate> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_cert_any> ::= <hs_rec_hdr_r> <ht_certificate> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_cert_cont>: chk('C18', <m>)
where forall <m> in <rsp_cert_any>: chk('C18', <m>)
<rsp_cert_frags> ::= <rsp_cert_cont>+ <rsp_cert_first> <rsp_cert_any>* | <rsp_cert_first> <rsp_cert_any>+
<rsp_certstatus_cont> ::= <hs_rec_hdr_r> <ht_certificate_status> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_certstatus_any> ::= <hs_rec_hdr_r> <ht_certificate_status> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_certstatus_cont>: chk('C18', <m>)
where forall <m> in <rsp_certstatus_any>: chk('C18', <m>)
<rsp_certstatus_frags> ::= <rsp_certstatus_cont>+ <rsp_certstatus_first> <rsp_certstatus_any>* | <rsp_certstatus_first> <rsp_certstatus_any>+
<rsp_certreq_cont> ::= <hs_rec_hdr_r> <ht_certificate_request> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_certreq_any> ::= <hs_rec_hdr_r> <ht_certificate_request> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_certreq_cont>: chk('C18', <m>)
where forall <m> in <rsp_certreq_any>: chk('C18', <m>)
<rsp_certreq_frags> ::= <rsp_certreq_cont>+ <rsp_certreq_first> <rsp_certreq_any>* | <rsp_certreq_first> <rsp_certreq_any>+
<rsp_nst_cont> ::= <hs_rec_hdr_r> <ht_new_session_ticket> <hs_len> <hs_mseq> <hs_foff_nz> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
<rsp_nst_any> ::= <hs_rec_hdr_r> <ht_new_session_ticket> <hs_len> <hs_mseq> <hs_foff_any> <hs_flen> <byte>{minus(<hs_flen>, 1)} <last_byte>
where forall <m> in <rsp_nst_cont>: chk('C18', <m>)
where forall <m> in <rsp_nst_any>: chk('C18', <m>)
<rsp_nst_frags> ::= <rsp_nst_cont>+ <rsp_nst_first> <rsp_nst_any>* | <rsp_nst_first> <rsp_nst_any>+
<rsp_ske_frags> ::= <rsp_ske_cont>+ <rsp_ske_first> <rsp_ske_any>* | <rsp_ske_first> <rsp_ske_any>+
<ht_any> ::= <byte>
<hs_foff_nz> ::= b'\x00\x00' r'[\x01-\xff]' | b'\x00' r'[\x01-\xff]' <byte> | r'[\x01-\xff]' <byte>{2}
<rsp_ccs> ::= <ct_ccs> <rec_version> <epoch0> <seq48> <rec_len> b'\x01'
where forall <m> in <rsp_ccs>: chk('C18', <m>)
# RFC 9146 3/4: a protected record of the server is in the tls12_cid format (outer type tls12_cid, the client's CID before the length field) exactly if the client offered a non-empty connection_id and the ServerHello answered the
# extension; otherwise in the RFC 6347 format. The CID of the client has no length field of its own: its length is the one the client offered (cid_rx_n()). The inner content type of a tls12_cid record is inside the protected
# fragment (DTLSInnerPlaintext), so each nonterminal checks it after the party class decrypted the record (rec_real_is); the other checks of the nonterminal (chk, enc_alert_end, ...) read the decrypted record the same way.
<cid_r> ::= <byte>{cid_rx_n()}
<rsp_fin_enc> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
# RFC 5246 7.4.9: the server's Finished carries the correct verify_data (S.server_finished_ok, decrypted and compared by the party class)
where forall <f> in <rsp_fin_enc>: fin_ok(<f>) and chk('C138', <f>) and chk('C18', <f>)
# RFC 6347 4.2.3: a Finished that the server splits over several protected records: <rsp_fin_enc_first> is the first fragment (offset 0, shorter than the 12 bytes of verify_data), <rsp_fin_enc_mid> every later one that stops short of byte 12, <rsp_fin_enc_last> the one that reaches the end (same record syntax;
# the decrypted fragment_offset / fragment_length decide, `fin_first_ok`, `fin_mid_ok`, `fin_last_ok`); the verify_data is compared when the fragment that completes the 12 bytes arrives (the whole message is checked once, from its last part).
# C18 (RFC 6347 4.2.3, the fragments jointly cover the whole message): the flight needs <rsp_fin_enc_last>, so a Finished whose fragments stop short or leave a gap does not parse.
# A whole Finished is <rsp_fin_enc>, so the flight ends there and Fandango does not wait for more.
<rsp_fin_enc_first> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <f> in <rsp_fin_enc_first>: fin_first_ok(<f>) and chk('C138', <f>) and chk('C18', <f>)
where forall <m> in <rsp_fin_enc_first>: rec_real_is(<m>, 22)
<rsp_fin_enc_mid> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <f> in <rsp_fin_enc_mid>: fin_mid_ok(<f>) and chk('C138', <f>) and chk('C18', <f>)
where forall <m> in <rsp_fin_enc_mid>: rec_real_is(<m>, 22)
<rsp_fin_enc_last> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <f> in <rsp_fin_enc_last>: fin_last_ok(<f>) and chk('C138', <f>) and chk('C18', <f>)
where forall <m> in <rsp_fin_enc_last>: rec_real_is(<m>, 22)
# RFC 5246 6.2.3 / RFC 6347 4.1.2: the MAC / AEAD tag (and CBC padding) of every protected record of the server verifies (S.decrypt over epoch||sequence number||type||version||length); chk('REC')
where forall <f> in <rsp_enc_app>: chk('C138', <f>) and chk('REC', <f>)
where forall <f> in <rsp_enc_alert>: chk('C138', <f>) and chk('REC', <f>)
<rsp_enc_app> ::= <ct_app> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
<rsp_enc_alert> ::= <ct_alert> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <m> in <rsp_fin_enc>: rec_real_is(<m>, 22)
where forall <m> in <rsp_enc_app>: rec_real_is(<m>, 23)
where forall <m> in <rsp_enc_alert>: rec_real_is(<m>, 21)
where forall <m> in <rsp_enc_ccs>: rec_real_is(<m>, 20)
where forall <m> in <rsp_enc_hs_r>: rec_real_is(<m>, 22)
where forall <m> in <rsp_enc_hello_request>: rec_real_is(<m>, 22)

# Alert (RFC 5246 7.2)
<rsp_alert_plain> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <alert_level> <alert_desc>
where forall <m> in <rsp_alert_plain>: chk('C111', <m>)
<alert_level> ::= <al_warning> | <al_fatal>
<al_warning> ::= b'\x01'
<al_fatal> ::= b'\x02'
<alert_desc> ::= <ad_close_notify> | <ad_unexpected_message> | <ad_bad_record_mac> | <ad_record_overflow> | <ad_decompression_failure> | <ad_handshake_failure> | <ad_bad_certificate> | <ad_unsupported_certificate> | <ad_certificate_revoked> | <ad_certificate_expired> | <ad_certificate_unknown> | <ad_illegal_parameter> | <ad_unknown_ca> | <ad_access_denied> | <ad_decode_error> | <ad_decrypt_error> | <ad_protocol_version> | <ad_insufficient_security> | <ad_internal_error> | <ad_inappropriate_fallback> | <ad_user_canceled> | <ad_no_renegotiation> | <ad_unsupported_extension> | <ad_certificate_unobtainable> | <ad_unrecognized_name> | <ad_bad_certificate_status_response> | <ad_bad_certificate_hash_value> | <ad_unknown_psk_identity> | <ad_no_application_protocol>
<ad_close_notify> ::= b'\x00'
<ad_unexpected_message> ::= b'\x0a'
<ad_bad_record_mac> ::= b'\x14'
<ad_record_overflow> ::= b'\x16'
<ad_decompression_failure> ::= b'\x1e'
<ad_handshake_failure> ::= b'\x28'
<ad_bad_certificate> ::= b'\x2a'
<ad_unsupported_certificate> ::= b'\x2b'
<ad_certificate_revoked> ::= b'\x2c'
<ad_certificate_expired> ::= b'\x2d'
<ad_certificate_unknown> ::= b'\x2e'
<ad_illegal_parameter> ::= b'\x2f'
<ad_unknown_ca> ::= b'\x30'
<ad_access_denied> ::= b'\x31'
<ad_decode_error> ::= b'\x32'
<ad_decrypt_error> ::= b'\x33'
<ad_protocol_version> ::= b'\x46'
<ad_insufficient_security> ::= b'\x47'
<ad_internal_error> ::= b'\x50'
<ad_inappropriate_fallback> ::= b'\x56'
<ad_user_canceled> ::= b'\x5a'
<ad_no_renegotiation> ::= b'\x64'
<ad_unsupported_extension> ::= b'\x6e'
<ad_certificate_unobtainable> ::= b'\x6f'
<ad_unrecognized_name> ::= b'\x70'
<ad_bad_certificate_status_response> ::= b'\x71'
<ad_bad_certificate_hash_value> ::= b'\x72'
<ad_unknown_psk_identity> ::= b'\x73'
<ad_no_application_protocol> ::= b'\x78'

# ---- client flight 5 (RFC 5246 7.4.6-7.4.9, RFC 6347 4.2.4) ----
# empty Certificate (no suitable certificate, RFC 5246 7.4.6): certificate_list of length 0 -> handshake length 3, record length 15
<req_cert_empty> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> b'\x00\x0f' <ht_certificate> b'\x00\x00\x03' <hs_mseq_c> <hs_foff0> b'\x00\x00\x03' b'\x00\x00\x00'



# ---- renegotiation and resumption on the established association (RFC 6347 4.2.8, RFC 5746 3.5/3.7, RFC 7627 5.3, RFC 5246 7.4.1.2) ----
# A new handshake (message_seq 0) in a protected record of epoch 1. The server may ignore it (silence, timer), refuse it with an alert (no_renegotiation), or answer with a
# HelloVerifyRequest / ServerHello (protected records); the rest of a renegotiation handshake is not derived (TODO at the end of this file).
<ex_reneg> ::= <TimerControl:tm_start> <Client:req_reneg> <rsp_reneg_reply>
# reply to a ClientHello of a rehandshake: a closing alert (fatal or close_notify, RFC 5246 7.2.1/7.2.2) ends the connection (the client answers with its close_notify), the warning no_renegotiation (RFC 5746 4.2) leaves the association usable,
# a handshake reply (checked by the chk of <rsp_enc_hs_r>) or silence (a server that ignores renegotiation)
<rsp_reneg_reply> ::= <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <Client:req_close_notify> <st_closed> | <Server:rsp_enc_alert_noreneg> <TimerControl:tm_cancel> <st_established> | <rsp_enc_hs_reply> <TimerControl:tm_cancel> <st_reneg_hs> | <TimerEvent:tm_expired> <st_established>
# RFC 5246 7.3, RFC 6347 4.2.4: the rest of the handshake after the server's first flight (protected under the old epoch). Full handshake: the server's flight ends with the ServerHelloDone, the client answers with
# ClientKeyExchange, ChangeCipherSpec (old epoch) and Finished (new epoch), the server with ChangeCipherSpec and Finished. Abbreviated handshake (resumption by session id or ticket, RFC 5246 7.3, RFC 5077 3.4): the
# server sends ChangeCipherSpec and Finished first, the client answers with ChangeCipherSpec and Finished. An alert ends the handshake. The session goes on in <st_established> with the keys of the new epoch.
# Messages the server sends on its own initiative in this state (shared with <st_established>): a closure or fatal alert (the client answers with its close_notify, RFC 5246 7.2.1), a warning alert,
# application data, and a HelloRequest (RFC 5246 7.4.1.1: ignored by a client that is negotiating a session, so no reply is due; it stays out of the transcript, S._server_hs)
<st_reneg_hs> ::= <ex_reneg_full> | <ex_reneg_resumed> | <ex_unsol_close_re> | <ex_unsol_warning_re> | <ex_unsol_app_re> | <ex_unsol_hello_request_re>
<ex_unsol_close_re> ::= <Server:rsp_enc_alert_end> <Client:req_close_notify> <st_closed>
<ex_unsol_warning_re> ::= <Server:rsp_enc_alert_warn> <st_reneg_hs>
<ex_unsol_app_re> ::= <Server:rsp_enc_app> <st_reneg_hs>
<ex_unsol_hello_request_re> ::= <Server:rsp_enc_hello_request> <st_reneg_hs>
<ex_reneg_full> ::= <Client:req_cke_re> <Client:req_ccs_re> <Client:req_fin> <rsp_reneg_done>
<rsp_reneg_done> ::= <Server:rsp_enc_hs_r>? <Server:rsp_enc_ccs> (<Server:rsp_fin_enc> | <Server:rsp_fin_enc_first> <Server:rsp_fin_enc_mid>* <Server:rsp_fin_enc_last>) <st_established> | <Server:rsp_enc_alert_end> <Client:req_close_notify> <st_closed>
<ex_reneg_resumed> ::= <Server:rsp_enc_ccs> (<Server:rsp_fin_enc> | <Server:rsp_fin_enc_first> <Server:rsp_fin_enc_mid>* <Server:rsp_fin_enc_last>) <Client:req_ccs_re> <Client:req_fin> <st_established>
# the ChangeCipherSpec of the server in a renegotiation handshake: a protected record (the old epoch) that decrypts to the value 1; (C92) with a presented ticket and a non-empty session_id the ServerHello of an accepted
# resumption carries the ClientHello's session_id (RFC 5077 3.4)
<rsp_enc_ccs> ::= <ct_ccs> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <m> in <rsp_enc_ccs>: enc_ccs_ok(<m>) and chk('C92', <m>) and chk('C18', <m>) and chk('NSTRE', <m>)
# ClientKeyExchange of the renegotiation (the key exchange of the suite the server selected: S.cke_fbody builds its body: PSK identity and / or the ECDH value of the server's curve), protected under the old epoch
<req_cke_re> ::= <enc_rec_cke_re>
<enc_rec_cke_re> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_cke_re>)
<plain_rec_cke_re> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> <rec_len_p> <ht_client_key_exchange> <hs_hdr_c> <cke_re_body> := S.dec_rec(<enc_rec_cke_re>)
where forall <r> in <plain_rec_cke_re>: <r>.<rec_len_p> == be(12 + len(bytes(<r>.<cke_re_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_re_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_re_body>)), 3)
<cke_re_body> ::= <byte>+ := S.cke_fbody()
# ChangeCipherSpec of the client in a renegotiation handshake: protected under the old epoch; it introduces the next epoch (RFC 6347 4.1)
<req_ccs_re> ::= <enc_rec_ccs_re>
<enc_rec_ccs_re> ::= <ct_ccs> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_ccs_re>)
<plain_rec_ccs_re> ::= <ct_ccs> <ver_12> <epoch1> <rec_seq1> b'\x00\x01' b'\x01' := S.dec_rec(<enc_rec_ccs_re>)
<rsp_reneg_bad_reply> ::= <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <Client:req_close_notify> <st_closed> | <Server:rsp_enc_alert_noreneg> <TimerControl:tm_cancel> <st_established> | <rsp_enc_hs_reply> <TimerControl:tm_cancel> <st_reneg_hs> | <TimerEvent:tm_expired> <st_established>
<rsp_enc_alert_noreneg> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_noreneg>: enc_alert_is(<a>, 1, 100)
<rsp_enc_alert_warn> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_warn>: enc_alert_warning(<a>)
# a ClientHello that breaks a mandatory requirement of the renegotiation (RFC 5746 3.7: missing renegotiation_info, SCSV present, wrong client_verify_data; RFC 7627 5.3 resumption without
# extended_master_secret; RFC 6066 3 resumption with another server_name): the server MUST abort (an alert, or silence of a server that does not renegotiate; a reply that goes on with the handshake fails `chk` in <rsp_enc_hs_r>)
<ex_reneg_bad> ::= <TimerControl:tm_start> <Client:req_reneg_bad> <rsp_reneg_bad_reply>
<rsp_enc_hs_reply> ::= <Server:rsp_enc_hs_r>+
<rsp_enc_hs_r> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <m> in <rsp_enc_hs_r>: chk('C39', <m>) and chk('C40', <m>) and chk('C41', <m>) and chk('C42', <m>) and chk('C43', <m>) and chk('C44', <m>) and chk('C47', <m>) and chk('C48', <m>) and chk('C51', <m>) and chk('C52', <m>) and chk('C53', <m>) and chk('C54', <m>) and chk('C55', <m>) and chk('C59', <m>) and chk('C72', <m>) and chk('C95', <m>) and chk('C166', <m>) and chk('C96', <m>) and chk('C97', <m>) and chk('C18', <m>)
<req_reneg> ::= <enc_rec_reneg>
<enc_rec_reneg> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_reneg>)
<plain_rec_reneg> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> <rec_len_p> <ht_client_hello> <hs_hdr_re> <ch_body_re> := S.dec_rec(<enc_rec_reneg>)
where forall <r> in <plain_rec_reneg>: <r>.<rec_len_p> == be(12 + len(bytes(<r>.<ch_body_re>)), 2) and <r>.<hs_hdr_re>.<hs_len> == be(len(bytes(<r>.<ch_body_re>)), 3) and <r>.<hs_hdr_re>.<hs_flen> == be(len(bytes(<r>.<ch_body_re>)), 3)
<req_reneg_bad> ::= <enc_rec_reneg_bad>
<enc_rec_reneg_bad> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_reneg_bad>)
<plain_rec_reneg_bad> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> <rec_len_p> <ht_client_hello> <hs_hdr_re> <ch_body_re_bad> := S.dec_rec(<enc_rec_reneg_bad>)
where forall <r> in <plain_rec_reneg_bad>: <r>.<rec_len_p> == be(12 + len(bytes(<r>.<ch_body_re_bad>)), 2) and <r>.<hs_hdr_re>.<hs_len> == be(len(bytes(<r>.<ch_body_re_bad>)), 3) and <r>.<hs_hdr_re>.<hs_flen> == be(len(bytes(<r>.<ch_body_re_bad>)), 3)
# the first message of a new handshake has message_seq 0 (RFC 6347 4.2.2)
<hs_hdr_re> ::= <hs_len> b'\x00\x00' <hs_foff0> <hs_flen>
<ch_body_re> ::= <ch_body_re_full> | <ch_body_re_resume> | <ch_body_re_ticket>
<ch_body_re_bad> ::= <ch_body_re_nosignal> | <ch_body_re_scsv> | <ch_body_re_wrongcvd> | <ch_body_re_resume_no_ems> | <ch_body_re_resume_sni> | <ch_body_re_resume_nosuite>
# full renegotiation: empty session_id, the negotiated suite, renegotiation_info with the saved client_verify_data (empty in a legacy renegotiation), no SCSV (RFC 5746 3.5)
<ch_body_re_full> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re>
# resumption of the current session: its session_id and a cipher list with its suite (RFC 5246 7.4.1.2), extended_master_secret (RFC 7627 5.3)
<ch_body_re_resume> ::= <ch_version> <ch_random> <ch_sid_cur> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re>
# RFC 5077 3.4: a ClientHello that presents the ticket of the NewSessionTicket the server sent (session_ticket extension with the ticket) and a non-empty session_id (here a new one of 32 bytes: the server that accepts
# the ticket echoes it, C92); a server that does not accept the ticket answers with a full handshake (new ticket or not) or an alert; a ClientHello without a ticket received sends the empty ticket (a request for a new one)
<ch_body_re_ticket> ::= <ch_version> <ch_random> <ch_sid_new> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re_ticket>
<ch_sid_new> ::= b'\x20' <sid_new_bytes>
<sid_new_bytes> ::= <byte>{32}
<ch_exts_re_ticket> ::= <ch_ext_len> <ext_ems> <ext_reneg_cvd> <ext_session_ticket_re> <ext_etm>?
where forall <c> in <ch_exts_re_ticket>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_session_ticket_re> ::= <ext_type_session_ticket> <ticket_ext_len> <ticket_ext_bytes>
<ticket_ext_len> ::= <byte>{2}
<ticket_ext_bytes> ::= <byte>* := S.ticket_val()
where forall <e> in <ext_session_ticket_re>: <e>.<ticket_ext_len> == be(len(bytes(<e>.<ticket_ext_bytes>)), 2)
<ch_body_re_nosignal> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re_nosignal>
<ch_body_re_scsv> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_cur_scsv> <ch_compression> <ch_exts_re>
<ch_body_re_wrongcvd> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re_wrong>
<ch_body_re_resume_no_ems> ::= <ch_version> <ch_random> <ch_sid_cur> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re_no_ems>
<ch_body_re_resume_sni> ::= <ch_version> <ch_random> <ch_sid_cur> <ch_cookie_empty> <cs_vec_cur> <ch_compression> <ch_exts_re_sni>
<cs_vec_cur> ::= b'\x00\x02' <cs_cur>
<cs_vec_cur_scsv> ::= b'\x00\x04' <cs_cur> <cs_scsv>
<cs_cur> ::= <byte>{2} := S.cur_suite()
# RFC 5246 7.4.1.2 (C166): a resuming ClientHello whose cipher_suites do not include the session's suite (a suite code the server cannot have selected: one alternative per value, <cs_unknown>)
<ch_body_re_resume_nosuite> ::= <ch_version> <ch_random> <ch_sid_cur> <ch_cookie_empty> <cs_vec_other> <ch_compression> <ch_exts_re>
<cs_vec_other> ::= b'\x00\x02' <cs_other>
<cs_other> ::= <cs_unknown>
<ch_sid_cur> ::= <sid_cur_len> <sid_cur_bytes>
<sid_cur_len> ::= <byte> := be(len(S.cur_sid()), 1)
<sid_cur_bytes> ::= <byte>{n(<sid_cur_len>)} := S.cur_sid()
<ch_exts_re> ::= <ch_ext_len> <ext_ems> <ext_reneg_cvd> <ext_etm>?
<ch_exts_re_nosignal> ::= <ch_ext_len> <ext_ems> <ext_etm>?
<ch_exts_re_wrong> ::= <ch_ext_len> <ext_ems> <ext_reneg_wrong>
<ch_exts_re_no_ems> ::= <ch_ext_len> <ext_reneg_cvd>
<ch_exts_re_sni> ::= <ch_ext_len> <ext_ems> <ext_reneg_cvd> <ext_sni_unknown>
where forall <c> in <ch_exts_re>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_exts_re_nosignal>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_exts_re_wrong>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_exts_re_no_ems>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
where forall <c> in <ch_exts_re_sni>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
# renegotiation_info (RFC 5746 3.2): renegotiated_connection<0..255>
<ext_reneg_cvd> ::= <ext_type_reneg> <reneg_ext_len> <reneg_conn_len> <reneg_conn>
<ext_reneg_wrong> ::= <ext_type_reneg> <reneg_ext_len> <reneg_conn_len> <reneg_conn_wrong>
<reneg_ext_len> ::= <byte>{2}
<reneg_conn_len> ::= <byte>
<reneg_conn> ::= <byte>* := S.reneg_cvd()
<reneg_conn_wrong> ::= <byte>* := S.reneg_cvd_wrong()
where forall <e> in <ext_reneg_cvd>: <e>.<reneg_ext_len> == be(len(bytes(<e>.<reneg_conn>)) + 1, 2) and <e>.<reneg_conn_len> == be(len(bytes(<e>.<reneg_conn>)), 1)
where forall <e> in <ext_reneg_wrong>: <e>.<reneg_ext_len> == be(len(bytes(<e>.<reneg_conn_wrong>)) + 1, 2) and <e>.<reneg_conn_len> == be(len(bytes(<e>.<reneg_conn_wrong>)), 1)

# ---- client certificate (RFC 5246 7.4.6, 7.4.8, RFC 8422 3) after a CertificateRequest ----
# an empty certificate_list (no suitable certificate): ClientKeyExchange follows, no CertificateVerify
<ex_cert_empty> ::= <Client:req_cert_empty> <st_ecdhe>
# RFC 5246 7.4.8: a CertificateVerify MUST immediately follow the ClientKeyExchange: here a non-empty Certificate is followed by a CertificateVerify in another position (before the ClientKeyExchange); the spec makes no reaction mandatory: every reply is accepted
# (a fatal alert ends the session; silence under the timer ends it too: a server that silently dropped the out-of-order CertificateVerify (Mbed TLS resets its handshake) no longer answers the later, in-order messages, whose message_seq the dropped message has used up)
<ex_cert_cv_early> ::= <Client:req_cert_client_early> (<Server:rsp_alert_fatal> <st_closed> | <TimerControl:tm_start> <Client:req_cert_verify_early> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>))
<req_cert_client_early> ::= <req_cert_client>
<req_cert_verify_early> ::= <req_cert_verify_bad>
# the Certificate that a CertificateRequest demands is missing: ClientKeyExchange straight after the ServerHelloDone (RFC 5246 7.4.6)
<ex_cke_no_cert> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_no_cert> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_cke_ecdhe_no_cert> ::= <req_cke_ecdhe>
# an empty Certificate followed by a CertificateVerify (RFC 8422 3: after an empty Certificate no CertificateVerify is sent)
<ex_cert_empty_verify> ::= <Client:req_cert_empty_cv> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_cv> <TimerControl:tm_start> <Client:req_cert_verify_junk> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>))
<req_cert_empty_cv> ::= <req_cert_empty>
<req_cke_ecdhe_cv> ::= <req_cke_ecdhe>
<ht_certificate_verify> ::= b'\x0f'
<req_cert_verify_junk> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_verify> <hs_hdr_c> <cv_body_junk>
where forall <r> in <req_cert_verify_junk>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cv_body_junk>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cv_body_junk>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cv_body_junk>)), 3)
<cv_body_junk> ::= <sigalg_pair_c> <cv_sig_len> <cv_sig_junk>
where forall <b> in <cv_body_junk>: <b>.<cv_sig_len> == be(len(bytes(<b>.<cv_sig_junk>)), 2)
<cv_sig_len> ::= <byte>{2}
<cv_sig_junk> ::= <byte>{8,64}
# a non-empty client Certificate whose certificate and signature fit the CertificateRequest, then ClientKeyExchange, CertificateVerify, ChangeCipherSpec and Finished (flight 5)
<ex_cert_client> ::= <Client:req_cert_client> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_c> <Client:req_cert_verify> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_ccs_c> <Client:req_fin_c> <flight6_or_alert>))
<req_cke_ecdhe_c> ::= <req_cke_ecdhe>
# RFC 6347 4.2.3: the client Certificate in two or three fragments (contiguous ranges of the message body, in order; the Finished hash and the CertificateVerify cover the message as if sent whole, RFC 6347 4.2.6)
<ex_cert_client_frag2> ::= <Client:req_cert_f1> <Client:req_cert_f2> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_c> <Client:req_cert_verify> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_ccs_c> <Client:req_fin_c> <flight6_or_alert>))
<ex_cert_client_frag3> ::= <Client:req_cert_g1> <Client:req_cert_g2> <Client:req_cert_g3> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_c> <Client:req_cert_verify> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_ccs_c> <Client:req_fin_c> <flight6_or_alert>))
<req_cert_f1> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <cc_total_len> <hs_mseq_c> <hs_foff0> <cc_flen_f1> <cc_part_f1>
where forall <r> in <req_cert_f1>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cc_part_f1>)), 2)
<cc_flen_f1> ::= <byte>{3} := be(len(S.ccert_fpart(1, 2)), 3)
<cc_part_f1> ::= <byte>{n(<cc_flen_f1>)} := S.ccert_fpart(1, 2)
<req_cert_f2> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <cc_total_len> <hs_mseq_c> <cc_foff_f2> <cc_flen_f2> <cc_part_f2>
where forall <r> in <req_cert_f2>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cc_part_f2>)), 2)
<cc_foff_f2> ::= <byte>{3} := be(S.ccert_foff(2, 2), 3)
<cc_flen_f2> ::= <byte>{3} := be(len(S.ccert_fpart(2, 2)), 3)
<cc_part_f2> ::= <byte>{n(<cc_flen_f2>)} := S.ccert_fpart(2, 2)
<req_cert_g1> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <cc_total_len> <hs_mseq_c> <hs_foff0> <cc_flen_g1> <cc_part_g1>
where forall <r> in <req_cert_g1>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cc_part_g1>)), 2)
<cc_flen_g1> ::= <byte>{3} := be(len(S.ccert_fpart(1, 3)), 3)
<cc_part_g1> ::= <byte>{n(<cc_flen_g1>)} := S.ccert_fpart(1, 3)
<req_cert_g2> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <cc_total_len> <hs_mseq_c> <cc_foff_g2> <cc_flen_g2> <cc_part_g2>
where forall <r> in <req_cert_g2>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cc_part_g2>)), 2)
<cc_foff_g2> ::= <byte>{3} := be(S.ccert_foff(2, 3), 3)
<cc_flen_g2> ::= <byte>{3} := be(len(S.ccert_fpart(2, 3)), 3)
<cc_part_g2> ::= <byte>{n(<cc_flen_g2>)} := S.ccert_fpart(2, 3)
<req_cert_g3> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <cc_total_len> <hs_mseq_c> <cc_foff_g3> <cc_flen_g3> <cc_part_g3>
where forall <r> in <req_cert_g3>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cc_part_g3>)), 2)
<cc_foff_g3> ::= <byte>{3} := be(S.ccert_foff(3, 3), 3)
<cc_flen_g3> ::= <byte>{3} := be(len(S.ccert_fpart(3, 3)), 3)
<cc_part_g3> ::= <byte>{n(<cc_flen_g3>)} := S.ccert_fpart(3, 3)
<cc_total_len> ::= <byte>{3} := be(S.ccert_ftotal(), 3)
<req_ccs_c> ::= <req_ccs>
<req_fin_c> ::= <req_fin>
# RFC 5246 7.4.4: a client certificate signed with a pair that is not in supported_signature_algorithms; the certificate is not accepted (any reply: alert, silence, or - with optional client authentication - the handshake goes on)
<ex_cert_client_bad_sig> ::= <Client:req_cert_client_bad_sig> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_bs> <TimerControl:tm_start> <Client:req_cert_verify_bs> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <Client:req_ccs_bs> <Client:req_fin_bs> <rsp_cert_bad_end>))
# RFC 5246 7.4.4: a client certificate key of a type that is not in certificate_types
<ex_cert_client_bad_type> ::= <Client:req_cert_client_bad_type> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_bt> <TimerControl:tm_start> <Client:req_cert_verify_bt> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <Client:req_ccs_bt> <Client:req_fin_bt> <rsp_cert_bad_end>))
# RFC 5246 7.4.8: a CertificateVerify whose signature algorithm does not fit the certificate key
<ex_cert_client_bad_cv> ::= <Client:req_cert_client_cv> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_bc> <TimerControl:tm_start> <Client:req_cert_verify_bad> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <Client:req_ccs_bc> <Client:req_fin_bc> <rsp_cert_bad_end>))
<rsp_cert_bad_end> ::= <flight6> <TimerControl:tm_cancel> <st_established> | <Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>
<req_cke_ecdhe_bs> ::= <req_cke_ecdhe>
<req_cke_ecdhe_bt> ::= <req_cke_ecdhe>
<req_cke_ecdhe_bc> ::= <req_cke_ecdhe>
<req_ccs_bs> ::= <req_ccs>
<req_ccs_bt> ::= <req_ccs>
<req_ccs_bc> ::= <req_ccs>
<req_fin_bs> ::= <req_fin>
<req_fin_bt> ::= <req_fin>
<req_fin_bc> ::= <req_fin>
<req_cert_client> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <hs_hdr_c> <cert_msg_body>
<req_cert_client_cv> ::= <req_cert_client>
<req_cert_client_bad_sig> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <hs_hdr_c> <cert_msg_body_bs>
<req_cert_client_bad_type> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate> <hs_hdr_c> <cert_msg_body_bt>
where forall <r> in <req_cert_client>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_msg_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_msg_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_msg_body>)), 3)
where forall <r> in <req_cert_client_bad_sig>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_msg_body_bs>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_msg_body_bs>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_msg_body_bs>)), 3)
where forall <r> in <req_cert_client_bad_type>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_msg_body_bt>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_msg_body_bt>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_msg_body_bt>)), 3)
# Certificate (RFC 5246 7.4.2): certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1>; the DER is the configured client certificate (generated key, signature pair chosen from the CertificateRequest)
<cert_msg_body> ::= <cert_list_len_c> <cert_der_len_c> <cert_der_c>
<cert_msg_body_bs> ::= <cert_list_len_c> <cert_der_len_c> <cert_der_bs>
<cert_msg_body_bt> ::= <cert_list_len_c> <cert_der_len_c> <cert_der_bt>
where forall <b> in <cert_msg_body>: <b>.<cert_der_len_c> == be(len(bytes(<b>.<cert_der_c>)), 3) and <b>.<cert_list_len_c> == be(len(bytes(<b>.<cert_der_c>)) + 3, 3)
where forall <b> in <cert_msg_body_bs>: <b>.<cert_der_len_c> == be(len(bytes(<b>.<cert_der_bs>)), 3) and <b>.<cert_list_len_c> == be(len(bytes(<b>.<cert_der_bs>)) + 3, 3)
where forall <b> in <cert_msg_body_bt>: <b>.<cert_der_len_c> == be(len(bytes(<b>.<cert_der_bt>)), 3) and <b>.<cert_list_len_c> == be(len(bytes(<b>.<cert_der_bt>)) + 3, 3)
<cert_list_len_c> ::= <byte>{3}
<cert_der_len_c> ::= <byte>{3}
<cert_der_c> ::= <byte>+ := S.client_cert_der('ok')
<cert_der_bs> ::= <byte>+ := S.client_cert_der('bad_sig')
<cert_der_bt> ::= <byte>+ := S.client_cert_der('bad_type')
# CertificateVerify (RFC 5246 7.4.8): digitally-signed struct: SignatureAndHashAlgorithm and the signature over the handshake messages so far
<req_cert_verify> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_verify> <hs_hdr_c> <cv_body>
<req_cert_verify_bs> ::= <req_cert_verify>
<req_cert_verify_bt> ::= <req_cert_verify>
<req_cert_verify_bad> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_verify> <hs_hdr_c> <cv_body_bad>
where forall <r> in <req_cert_verify>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cv_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cv_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cv_body>)), 3)
where forall <r> in <req_cert_verify_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cv_body_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cv_body_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cv_body_bad>)), 3)
<cv_body> ::= <cv_pair_ok> <cv_sig_len> <cv_sig_ok>
<cv_body_bad> ::= <cv_pair_bad> <cv_sig_len> <cv_sig_bad>
where forall <b> in <cv_body>: <b>.<cv_sig_len> == be(len(bytes(<b>.<cv_sig_ok>)), 2)
where forall <b> in <cv_body_bad>: <b>.<cv_sig_len> == be(len(bytes(<b>.<cv_sig_bad>)), 2)
<cv_pair_ok> ::= <byte>{2} := S.cv_pair('ok')
<cv_pair_bad> ::= <byte>{2} := S.cv_pair('bad')
<cv_sig_ok> ::= <byte>+ := S.cv_sig('ok')
<cv_sig_bad> ::= <byte>+ := S.cv_sig('bad')
# RFC 5246 7.4.6: a Certificate that no CertificateRequest asked for (the Certificate "is only sent if the server requests a certificate"); the session ends with the server's reaction
<ex_cert_unreq_psk> ::= <TimerControl:tm_start> <Client:req_cert_unreq_psk> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_cert_unreq_ecdhe> ::= <TimerControl:tm_start> <Client:req_cert_unreq_ecdhe> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_cert_unreq_ecdhe_psk> ::= <TimerControl:tm_start> <Client:req_cert_unreq_ecdhe_psk> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_cert_unreq_psk> ::= <req_cert_empty>
<req_cert_unreq_ecdhe> ::= <req_cert_empty>
<req_cert_unreq_ecdhe_psk> ::= <req_cert_empty>

# ClientKeyExchange, PSK (RFC 4279 2): the configured identity only. Record, handshake and identity lengths are `where` equalities / recalled with the value.
<req_cke_psk> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_psk_body>
where forall <r> in <req_cke_psk>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_psk_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_psk_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_psk_body>)), 3)
<cke_psk_body> ::= <psk_identity_len> <psk_identity>
<psk_identity_len> ::= <byte>{2} := be(len(PSK_IDENTITY), 2)
<psk_identity> ::= <byte>{n(<psk_identity_len>)} := PSK_IDENTITY
# ClientKeyExchange with an unknown PSK identity (never the configured one)
<req_cke_psk_wrong_id> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_psk_wrong_body>
where forall <r> in <req_cke_psk_wrong_id>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_psk_wrong_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_psk_wrong_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_psk_wrong_body>)), 3)
<cke_psk_wrong_body> ::= <wrong_identity_len> <wrong_identity>
where forall <b> in <cke_psk_wrong_body>: <b>.<wrong_identity_len> == be(len(bytes(<b>.<wrong_identity>)), 2)
<wrong_identity_len> ::= <byte>{2}
<wrong_identity> ::= <byte>+ := wrong_identity()

# ClientKeyExchange, ECDHE (RFC 8422 5.7): ECPoint public<1..2^8-1>; the point is a fresh public value on the curve the server selected
<req_cke_ecdhe> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_ecdhe_body>
where forall <r> in <req_cke_ecdhe>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_body>)), 3)
<cke_ecdhe_body> ::= <ec_point_len> <ec_point>
<ec_point_len> ::= <byte> := be(S.point_len(), 1)
<ec_point> ::= <byte>{n(<ec_point_len>)} := gen_ecdh_point()
# ClientKeyExchange, ECDHE_PSK (RFC 5489 2): psk_identity + ECPoint
<req_cke_ecdhe_psk> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_ecdhe_psk_body>
where forall <r> in <req_cke_ecdhe_psk>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_psk_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_psk_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_psk_body>)), 3)
<cke_ecdhe_psk_body> ::= <psk_identity_len> <psk_identity> <ec_point_len> <ec_point>

# ChangeCipherSpec (RFC 5246 7.1)
<req_ccs> ::= <ct_ccs> <ver_12> <epoch0> <rec_seq0> b'\x00\x01' b'\x01'
# RFC 6347 4.2.3 (F15): the ClientKeyExchange of the selected key exchange sent as two (<req_cke_f1>, <req_cke_f2>) or three (<req_cke_g1>, <req_cke_g2>, <req_cke_g3>) contiguous fragments of one message (same length and message_seq, fragment_offset / fragment_length of each range);
# the Finished covers the message as if it were unfragmented (RFC 6347 4.2.6: S._client_hs reassembles it). The body is built once by S.cke_fbody (PSK identity and/or ECDH point of the curve the server chose)
<ex_cke_frag2> ::= <Client:req_cke_f1> (<Client:req_cke_f2> <Client:req_ccs> <Client:req_fin> <flight6_or_alert> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md
<ex_cke_frag3> ::= <Client:req_cke_g1> (<Client:req_cke_g2> <Client:req_cke_g3> <Client:req_ccs> <Client:req_fin> <flight6_or_alert> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md
<req_cke_f1> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <ck_total_len> <hs_mseq_c> <hs_foff0> <ck_flen_f1> <ck_part_f1>
where forall <r> in <req_cke_f1>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ck_part_f1>)), 2)
<ck_flen_f1> ::= <byte>{3} := be(len(S.cke_fpart(1, 2)), 3)
<ck_part_f1> ::= <byte>{n(<ck_flen_f1>)} := S.cke_fpart(1, 2)
<req_cke_f2> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <ck_total_len> <hs_mseq_c> <ck_foff_f2> <ck_flen_f2> <ck_part_f2>
where forall <r> in <req_cke_f2>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ck_part_f2>)), 2)
<ck_foff_f2> ::= <byte>{3} := be(S.cke_foff(2, 2), 3)
<ck_flen_f2> ::= <byte>{3} := be(len(S.cke_fpart(2, 2)), 3)
<ck_part_f2> ::= <byte>{n(<ck_flen_f2>)} := S.cke_fpart(2, 2)
<req_cke_g1> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <ck_total_len> <hs_mseq_c> <hs_foff0> <ck_flen_g1> <ck_part_g1>
where forall <r> in <req_cke_g1>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ck_part_g1>)), 2)
<ck_flen_g1> ::= <byte>{3} := be(len(S.cke_fpart(1, 3)), 3)
<ck_part_g1> ::= <byte>{n(<ck_flen_g1>)} := S.cke_fpart(1, 3)
<req_cke_g2> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <ck_total_len> <hs_mseq_c> <ck_foff_g2> <ck_flen_g2> <ck_part_g2>
where forall <r> in <req_cke_g2>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ck_part_g2>)), 2)
<ck_foff_g2> ::= <byte>{3} := be(S.cke_foff(2, 3), 3)
<ck_flen_g2> ::= <byte>{3} := be(len(S.cke_fpart(2, 3)), 3)
<ck_part_g2> ::= <byte>{n(<ck_flen_g2>)} := S.cke_fpart(2, 3)
<req_cke_g3> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <ck_total_len> <hs_mseq_c> <ck_foff_g3> <ck_flen_g3> <ck_part_g3>
where forall <r> in <req_cke_g3>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ck_part_g3>)), 2)
<ck_foff_g3> ::= <byte>{3} := be(S.cke_foff(3, 3), 3)
<ck_flen_g3> ::= <byte>{3} := be(len(S.cke_fpart(3, 3)), 3)
<ck_part_g3> ::= <byte>{n(<ck_flen_g3>)} := S.cke_fpart(3, 3)
<ck_total_len> ::= <byte>{3} := be(S.cke_ftotal(), 3)

# Finished (epoch 1, encrypted, RFC 5246 7.4.9): a converter pair between the plaintext handshake record and the protected record, as for application data.
# verify_data is the value of one nonterminal (recorded transcript hash + master secret).
<req_fin> ::= <enc_rec_fin>
<enc_rec_fin> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_fin>)
<plain_rec_fin> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> b'\x00\x18' <fin_msg> := S.dec_rec(<enc_rec_fin>)
<fin_msg> ::= <ht_finished> b'\x00\x00\x0c' <hs_mseq_c> <hs_foff0> b'\x00\x00\x0c' <fin_verify>
<fin_verify> ::= <byte>{12}
where forall <m> in <fin_msg>: <m>.<fin_verify> == S.client_verify_data()
# the epoch of the client's protected records: 1 after the first handshake's ChangeCipherSpec, the next one after the ChangeCipherSpec of a renegotiation / resumption handshake (RFC 6347 4.1: the epoch
# is incremented with each ChangeCipherSpec)
<epoch1> ::= <byte>{2} := be(max(1, S.epoch), 2)
# Finished with a wrong verify_data (breaks RFC 5246 7.4.9)
<req_fin_bad> ::= <enc_rec_fin_bad>
<enc_rec_fin_bad> ::= <ct_handshake> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_fin_bad>)
<plain_rec_fin_bad> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> b'\x00\x18' <fin_msg_bad> := S.dec_rec(<enc_rec_fin_bad>)
<fin_msg_bad> ::= <ht_finished> b'\x00\x00\x0c' <hs_mseq_c> <hs_foff0> b'\x00\x00\x0c' <fin_verify_bad>
<fin_verify_bad> ::= <byte>{12}
where forall <m> in <fin_msg_bad>: <m>.<fin_verify_bad> == S.bad_verify_data()

# application data (epoch 1, encrypted)
<req_appdata> ::= <enc_rec_app> | <enc_rec_app_nonce>
# RFC 5288 3: nonce_explicit is any unique 8-byte value (it MAY be the sequence number): a fresh random value
<enc_rec_app_nonce> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_nonce(<plain_rec_app_nonce>)
<plain_rec_app_nonce> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_nonce>)
<enc_rec_app> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app>)
<plain_rec_app> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app>)
# application data: the content only passes through the implementation; a few valid forms (length field and payload)
<app_record_body> ::= <app_empty> | <app_text> | <app_http> | <app_random>
<app_empty> ::= b'\x00\x00'
<app_text> ::= b'\x00\x05' b'hello'
<app_http> ::= b'\x00\x12' b'GET / HTTP/1.0\r\n\r\n'
<app_random> ::= b'\x00\x10' <byte>{16}

# close_notify closure alert (RFC 5246 7.2.1), epoch 1: converter pair
<req_close_notify> ::= <enc_rec_alert>
<enc_rec_alert> ::= <ct_alert> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_alert>)
<plain_rec_alert> ::= <ct_alert> <ver_12> <epoch1> <rec_seq1> b'\x00\x02' <al_warning> <ad_close_notify> := S.dec_rec(<enc_rec_alert>)

# alerts of the client before the handshake is complete (epoch 0, RFC 5246 7.2): closure or fatal
<req_alert_plain> ::= <ct_alert> <ver_12> <epoch0> <rec_seq0> b'\x00\x02' <alert_pair>
# RFC 5246 7.2: level and description of every alert the client sends come from the shared description rules (<ad_*>); a description that the spec defines as always fatal is only sent with level fatal, close_notify and no_renegotiation only as warnings
<alert_pair> ::= <al_warning> <ad_sent_warn> | <al_fatal> <ad_sent_fatal>
<ad_sent_warn> ::= <ad_close_notify> | <ad_user_canceled> | <ad_no_renegotiation> | <ad_bad_certificate> | <ad_unsupported_certificate> | <ad_certificate_revoked> | <ad_certificate_expired> | <ad_certificate_unknown> | <ad_certificate_unobtainable> | <ad_unrecognized_name>
<ad_sent_fatal> ::= <ad_unexpected_message> | <ad_bad_record_mac> | <ad_record_overflow> | <ad_decompression_failure> | <ad_handshake_failure> | <ad_bad_certificate> | <ad_unsupported_certificate> | <ad_certificate_revoked> | <ad_certificate_expired> | <ad_certificate_unknown> | <ad_illegal_parameter> | <ad_unknown_ca> | <ad_access_denied> | <ad_decode_error> | <ad_decrypt_error> | <ad_protocol_version> | <ad_insufficient_security> | <ad_internal_error> | <ad_inappropriate_fallback> | <ad_user_canceled> | <ad_unsupported_extension> | <ad_certificate_unobtainable> | <ad_unrecognized_name> | <ad_bad_certificate_status_response> | <ad_bad_certificate_hash_value> | <ad_unknown_psk_identity> | <ad_no_application_protocol>




# ---- violating / further requests (each its own nonterminal) ----
# RFC 6347 4.1.2.2 / RFC 7465: RC4 offered next to a valid suite (the server must not select it)
<req_ch_init_rc4_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_rc4_suite>
where forall <r> in <req_ch_init_rc4_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_rc4_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_rc4_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_rc4_suite>)), 3)
<ch_body_rc4_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_rc4_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_rc4_suite> ::= <cs_len> <cs_psk> <cs_rsa_rc4_128_sha> <cs_scsv>
where forall <v> in <cs_vec_rc4_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 5246 A.5: TLS_NULL_WITH_NULL_NULL offered next to a valid suite
<req_ch_init_null_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_null_suite>
where forall <r> in <req_ch_init_null_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_null_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_null_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_null_suite>)), 3)
<ch_body_null_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_null_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_null_suite> ::= <cs_len> <cs_psk> <cs_null_with_null_null> <cs_scsv>
where forall <v> in <cs_vec_null_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 5246 A.5: anonymous Diffie-Hellman suite offered
<req_ch_init_anon_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_anon_suite>
where forall <r> in <req_ch_init_anon_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_anon_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_anon_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_anon_suite>)), 3)
<ch_body_anon_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_anon_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_anon_suite> ::= <cs_len> <cs_psk> <cs_dh_anon_aes128_cbc_sha> <cs_scsv>
where forall <v> in <cs_vec_anon_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 10015 4: static-RSA key exchange suite offered
<req_ch_init_rsa_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_rsa_suite>
where forall <r> in <req_ch_init_rsa_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_rsa_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_rsa_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_rsa_suite>)), 3)
<ch_body_rsa_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_rsa_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_rsa_suite> ::= <cs_len> <cs_psk> <cs_rsa_aes128_cbc_sha> <cs_scsv>
where forall <v> in <cs_vec_rsa_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 10015 3: FFDHE (DHE_RSA) suite offered
<req_ch_init_ffdhe_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_ffdhe_suite>
where forall <r> in <req_ch_init_ffdhe_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_ffdhe_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_ffdhe_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_ffdhe_suite>)), 3)
<ch_body_ffdhe_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ffdhe_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_ffdhe_suite> ::= <cs_len> <cs_psk> <cs_dhe_rsa_aes128_gcm> <cs_scsv>
where forall <v> in <cs_vec_ffdhe_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 10015 2: non-ephemeral FFDH suite (DH_RSA) offered
<req_ch_init_ffdh_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_ffdh_suite>
where forall <r> in <req_ch_init_ffdh_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_ffdh_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_ffdh_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_ffdh_suite>)), 3)
<ch_body_ffdh_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ffdh_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_ffdh_suite> ::= <cs_len> <cs_psk> <cs_dh_rsa_aes128_cbc_sha> <cs_scsv>
where forall <v> in <cs_vec_ffdh_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 8422 / RFC 5246 A.5: static ECDH (ECDH_ECDSA) suite offered
<req_ch_init_ecdh_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_ecdh_suite>
where forall <r> in <req_ch_init_ecdh_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_ecdh_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_ecdh_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_ecdh_suite>)), 3)
<ch_body_ecdh_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_ecdh_suite> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_ecdh_suite> ::= <cs_len> <cs_psk> <cs_ecdh_ecdsa_aes128_cbc_sha> <cs_scsv>
where forall <v> in <cs_vec_ecdh_suite>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 5246 7.4.1.2: unrecognised cipher suites are ignored; the server goes on with the handshake (no alert)
<req_ch_init_unknown_suite> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_unknown_suite>
where forall <r> in <req_ch_init_unknown_suite>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_unknown_suite>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_unknown_suite>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_unknown_suite>)), 3)
# a server that supports none of the remaining suites answers with the handshake_failure alert (RFC 5246 7.4.1.3, 7.2.2), which is the only alert accepted
<ex_ch_init_unknown_suite> ::= <Client:req_ch_init_unknown_suite> (<rsp_ch1_cont> | <Server:rsp_alert_handshake_failure> <st_closed> | <Server:rsp_alert_illegal_parameter> <st_closed>)
# RFC 5487 / RFC 6347 4.1.2.2: PSK suites with NULL encryption and an HMAC (record = content || MAC); the same reply rule as for the unknown suite
<ex_ch_init_null_mac> ::= <Client:req_ch_init_null_mac> (<rsp_ch1_cont> | <Server:rsp_alert_handshake_failure> <st_closed> | <Server:rsp_alert_illegal_parameter> <st_closed>)
<req_ch_init_null_mac> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_null_mac>
where forall <r> in <req_ch_init_null_mac>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_null_mac>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_null_mac>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_null_mac>)), 3)
<ch_body_null_mac> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_null_mac> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_null_mac> ::= <cs_len> <cs_psk_null>+ <cs_psk> <cs_scsv>
where forall <v> in <cs_vec_null_mac>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
# RFC 8422 / RFC 5489 4: ECDHE suites with NULL encryption and an HMAC (record = content || MAC), each suite a code of its own; offered next to the usual suites by their own requests
<cs_ecdhe_null> ::= <cs_ecdhe_ecdsa_null_sha> | <cs_ecdhe_rsa_null_sha>
<cs_ecdhe_ecdsa_null_sha> ::= b'\xc0\x06'
<cs_ecdhe_rsa_null_sha> ::= b'\xc0\x10'
<cs_ecdhe_psk_null> ::= <cs_ecdhe_psk_null_sha> | <cs_ecdhe_psk_null_sha256> | <cs_ecdhe_psk_null_sha384>
<cs_ecdhe_psk_null_sha> ::= b'\xc0\x39'
<cs_ecdhe_psk_null_sha256> ::= b'\xc0\x3a'
<cs_ecdhe_psk_null_sha384> ::= b'\xc0\x3b'
# RFC 6209 (C147, F53): ARIA suites. They are offered by a ClientHello of their own (<req_ch_init_aria>: the ARIA suites first, then the others) and a ServerHello that selects one is accepted as every other ServerHello (<rsp_sh_psk>, <rsp_sh_ecdhe>, <rsp_sh_ecdhe_psk>, their _cu and _cid forms: the suite alternatives <cs_aria_psk>, <cs_aria_ecdhe>, <cs_aria_ecdhe_psk>).
# RFC 6209 2: every ARIA suite is a nonterminal of its own (PRF hash of RFC 6209 3.3: SHA-256 for the 128-bit suites, SHA-384 for the 256-bit suites, see ARIA_PRF in the party class)
<cs_aria_ecdhe_ecdsa_128_cbc> ::= b'\xc0\x48'  # TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256
<cs_aria_ecdhe_ecdsa_256_cbc> ::= b'\xc0\x49'  # TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384
<cs_aria_ecdhe_rsa_128_cbc> ::= b'\xc0\x4c'  # TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256
<cs_aria_ecdhe_rsa_256_cbc> ::= b'\xc0\x4d'  # TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384
<cs_aria_ecdhe_ecdsa_128_gcm> ::= b'\xc0\x5c'  # TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256
<cs_aria_ecdhe_ecdsa_256_gcm> ::= b'\xc0\x5d'  # TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
<cs_aria_ecdhe_rsa_128_gcm> ::= b'\xc0\x60'  # TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256
<cs_aria_ecdhe_rsa_256_gcm> ::= b'\xc0\x61'  # TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
<cs_aria_psk_128_cbc> ::= b'\xc0\x64'  # TLS_PSK_WITH_ARIA_128_CBC_SHA256
<cs_aria_psk_256_cbc> ::= b'\xc0\x65'  # TLS_PSK_WITH_ARIA_256_CBC_SHA384
<cs_aria_psk_128_gcm> ::= b'\xc0\x6a'  # TLS_PSK_WITH_ARIA_128_GCM_SHA256
<cs_aria_psk_256_gcm> ::= b'\xc0\x6b'  # TLS_PSK_WITH_ARIA_256_GCM_SHA384
<cs_aria_ecdhe_psk_128_cbc> ::= b'\xc0\x70'  # TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256
<cs_aria_ecdhe_psk_256_cbc> ::= b'\xc0\x71'  # TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384
<cs_aria_psk> ::= <cs_aria_psk_128_cbc> | <cs_aria_psk_256_cbc> | <cs_aria_psk_128_gcm> | <cs_aria_psk_256_gcm>
<cs_aria_ecdhe> ::= <cs_aria_ecdhe_ecdsa_128_cbc> | <cs_aria_ecdhe_ecdsa_256_cbc> | <cs_aria_ecdhe_rsa_128_cbc> | <cs_aria_ecdhe_rsa_256_cbc> | <cs_aria_ecdhe_ecdsa_128_gcm> | <cs_aria_ecdhe_ecdsa_256_gcm> | <cs_aria_ecdhe_rsa_128_gcm> | <cs_aria_ecdhe_rsa_256_gcm>
<cs_aria_ecdhe_psk> ::= <cs_aria_ecdhe_psk_128_cbc> | <cs_aria_ecdhe_psk_256_cbc>
<cs_aria> ::= <cs_aria_psk> | <cs_aria_ecdhe> | <cs_aria_ecdhe_psk>
<ex_ch_init_aria> ::= <Client:req_ch_init_aria> (<rsp_ch1_cont> | <Server:rsp_alert_handshake_failure> <st_closed> | <Server:rsp_alert_illegal_parameter> <st_closed>)
<req_ch_init_aria> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_aria>
where forall <r> in <req_ch_init_aria>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_aria>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_aria>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_aria>)), 3)
<ch_body_aria> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_aria> <ch_compression> <ch_extensions_r>
<cs_vec_aria> ::= <cs_len> <cs_aria>+ <cs_psk> <cs_ecdhe> <cs_ecdhe_psk> <cs_scsv>
where forall <v> in <cs_vec_aria>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<ex_ch_init_null_mac_ecdhe> ::= <Client:req_ch_init_null_mac_ecdhe> (<rsp_ch1_cont> | <Server:rsp_alert_handshake_failure> <st_closed> | <Server:rsp_alert_illegal_parameter> <st_closed>)
<req_ch_init_null_mac_ecdhe> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_null_mac_ecdhe>
where forall <r> in <req_ch_init_null_mac_ecdhe>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_null_mac_ecdhe>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_null_mac_ecdhe>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_null_mac_ecdhe>)), 3)
<ch_body_null_mac_ecdhe> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_null_mac_ecdhe> <ch_compression> <ch_extensions_r>
<cs_vec_null_mac_ecdhe> ::= <cs_len> <cs_ecdhe_null>+ <cs_ecdhe> <cs_scsv>
where forall <v> in <cs_vec_null_mac_ecdhe>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<ex_ch_init_null_mac_ecdhe_psk> ::= <Client:req_ch_init_null_mac_ecdhe_psk> (<rsp_ch1_cont> | <Server:rsp_alert_handshake_failure> <st_closed> | <Server:rsp_alert_illegal_parameter> <st_closed>)
<req_ch_init_null_mac_ecdhe_psk> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_null_mac_ecdhe_psk>
where forall <r> in <req_ch_init_null_mac_ecdhe_psk>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_null_mac_ecdhe_psk>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_null_mac_ecdhe_psk>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_null_mac_ecdhe_psk>)), 3)
<ch_body_null_mac_ecdhe_psk> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_null_mac_ecdhe_psk> <ch_compression> <ch_extensions_r>
<cs_vec_null_mac_ecdhe_psk> ::= <cs_len> <cs_ecdhe_psk_null>+ <cs_ecdhe_psk> <cs_scsv>
where forall <v> in <cs_vec_null_mac_ecdhe_psk>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<ch_body_unknown_suite> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_unknown> <ch_compression> <ch_extensions_noecc_r>
<cs_vec_unknown> ::= <cs_len> <cs_unknown> <cs_psk> <cs_scsv>
where forall <v> in <cs_vec_unknown>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<cs_unknown> ::= b'\xfe\x00' | b'\xfe\xfe' | b'\xff\x00'
# RFC 5246 7.4.1.2: a ClientHello without the extensions field (the server MUST accept it: only the continuing replies are accepted). It lacks extended_master_secret too:
# it is the one request that breaks RFC 7627 5.2 (C35); the spec makes no reaction to it mandatory except the acceptance of C169.
<ex_ch_init_no_ext> ::= <Client:req_ch_init_no_ext> <rsp_ch1_cont>
<req_ch_init_no_ext> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_no_ext>
where forall <r> in <req_ch_init_no_ext>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_no_ext>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_no_ext>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_no_ext>)), 3)
<ch_body_no_ext> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression>
# RFC 5288 4 / RFC 6655 5 / RFC 7251 3 / RFC 8996: AEAD suites offered in a DTLS 1.0 ClientHello (client_version {254,255})
<req_ch_init_dtls10_aead> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_dtls10_aead>
where forall <r> in <req_ch_init_dtls10_aead>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_dtls10_aead>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_dtls10_aead>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_dtls10_aead>)), 3)
<ch_body_dtls10_aead> ::= <ver_10> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_dtls10_ccm> <ch_compression> <ch_exts_dtls10_aead>
# the cipher list always holds an AES-CCM suite (RFC 6655 5)
<cs_vec_dtls10_ccm> ::= <cs_len> <cs_psk_ccm> <cs_psk>* <cs_scsv>
where forall <v> in <cs_vec_dtls10_ccm>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<cs_psk_ccm> ::= <cs_psk_aes128_ccm> | <cs_psk_aes256_ccm> | <cs_psk_aes128_ccm_8> | <cs_psk_aes256_ccm_8>
# RFC 7251 3: AES-CCM ECC suites offered in a DTLS 1.0 ClientHello
<req_ch_init_dtls10_ecc_ccm> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_dtls10_ecc_ccm>
where forall <r> in <req_ch_init_dtls10_ecc_ccm>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_dtls10_ecc_ccm>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_dtls10_ecc_ccm>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_dtls10_ecc_ccm>)), 3)
<ch_body_dtls10_ecc_ccm> ::= <ver_10> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_dtls10_ecc_ccm> <ch_compression> <ch_exts_dtls10_ecc_ccm>
<cs_vec_dtls10_ecc_ccm> ::= <cs_len> <cs_ecdhe_ccm> <cs_ecdhe>* <cs_scsv>
where forall <v> in <cs_vec_dtls10_ecc_ccm>: <v>.<cs_len> == be(len(bytes(<v>)) - 2, 2)
<cs_ecdhe_ccm> ::= <cs_ecdhe_ecdsa_aes128_ccm> | <cs_ecdhe_ecdsa_aes256_ccm> | <cs_ecdhe_ecdsa_aes128_ccm_8> | <cs_ecdhe_ecdsa_aes256_ccm_8>
<ch_exts_dtls10_ecc_ccm> ::= <ch_ext_len> <ext_groups> <ext_point_formats> <ext_ems> <ext_reneg>
where forall <c> in <ch_exts_dtls10_ecc_ccm>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ch_exts_dtls10_aead> ::= <ch_ext_len> <ext_ems> <ext_reneg>
where forall <c> in <ch_exts_dtls10_aead>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
# RFC 5246 7.4.1.2: compression_methods without null
<req_ch_init_no_null_comp> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_no_null_comp>
where forall <r> in <req_ch_init_no_null_comp>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_no_null_comp>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_no_null_comp>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_no_null_comp>)), 3)
<ch_body_no_null_comp> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <comp_no_null> <ch_exts_no_null_comp>
<ch_exts_no_null_comp> ::= <ch_ext_len> <ext_ems> <ext_reneg>
where forall <c> in <ch_exts_no_null_comp>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<comp_no_null> ::= b'\x01\x01'
# RFC 6066 3: two ServerName entries of the same name_type
<req_ch_init_sni_dup> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_sni_dup>
where forall <r> in <req_ch_init_sni_dup>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_sni_dup>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_sni_dup>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_sni_dup>)), 3)
<ch_body_sni_dup> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_sni_dup>
<ch_exts_sni_dup> ::= <ch_ext_len> <ext_ems> <ext_sni_dup> <ext_reneg>
where forall <c> in <ch_exts_sni_dup>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_sni_dup> ::= <ext_type_sni> <ext_len> <sni_list_len> <sni_entry> <sni_entry>
where forall <e> in <ext_sni_dup>: <e>.<ext_len> == be(len(bytes(<e>)) - 4, 2) and <e>.<sni_list_len> == be(len(bytes(<e>)) - 6, 2)
# RFC 6066 4: max_fragment_length value outside 1..4 (the server aborts with illegal_parameter)
<req_ch_init_mfl_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_mfl_bad>
where forall <r> in <req_ch_init_mfl_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_mfl_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_mfl_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_mfl_bad>)), 3)
<ch_body_mfl_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_mfl_bad>
<ch_exts_mfl_bad> ::= <ch_ext_len> <ext_ems> <ext_mfl_bad> <ext_reneg>
where forall <c> in <ch_exts_mfl_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_mfl_bad> ::= <ext_type_mfl> b'\x00\x01' <mfl_bad_value>
<mfl_bad_value> ::= b'\x00' | r'[\x05-\x7f]'
# RFC 5746 3.6: renegotiation_info with a non-empty renegotiated_connection in the initial handshake
<req_ch_init_reneg_nonempty> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_reneg_nonempty>
where forall <r> in <req_ch_init_reneg_nonempty>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_reneg_nonempty>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_reneg_nonempty>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_reneg_nonempty>)), 3)
<ch_body_reneg_nonempty> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_reneg_nonempty>
<ch_exts_reneg_nonempty> ::= <ch_ext_len> <ext_ems> <ext_reneg_nonempty>
where forall <c> in <ch_exts_reneg_nonempty>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_reneg_nonempty> ::= <ext_type_reneg> b'\x00\x0d\x0c' <byte>{12}
# RFC 6066 7: truncated_hmac with non-empty extension_data
<req_ch_init_trunc_hmac_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_trunc_hmac_bad>
where forall <r> in <req_ch_init_trunc_hmac_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_trunc_hmac_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_trunc_hmac_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_trunc_hmac_bad>)), 3)
<ch_body_trunc_hmac_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_trunc_hmac_bad>
<ch_exts_trunc_hmac_bad> ::= <ch_ext_len> <ext_ems> <ext_trunc_bad> <ext_reneg>
where forall <c> in <ch_exts_trunc_hmac_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_trunc_bad> ::= <ext_type_truncated_hmac> b'\x00\x01\x00'
# RFC 6066 5: client_certificate_url with non-empty extension_data
<req_ch_init_cert_url_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_cert_url_bad>
where forall <r> in <req_ch_init_cert_url_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cert_url_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_cert_url_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_cert_url_bad>)), 3)
<ch_body_cert_url_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_cert_url_bad>
<ch_exts_cert_url_bad> ::= <ch_ext_len> <ext_ems> <ext_cert_url_bad> <ext_reneg>
where forall <c> in <ch_exts_cert_url_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_cert_url_bad> ::= <ext_type_cert_url> b'\x00\x01\x00'
# RFC 6066 6: extension_data SHALL contain a valid TrustedAuthorities structure: an x509_name with an empty DistinguishedName (<1..2^16-1>), or an identifier_type that the IdentifierType enum does not define
<req_ch_init_trusted_ca_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_trusted_ca_bad>
where forall <r> in <req_ch_init_trusted_ca_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_trusted_ca_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_trusted_ca_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_trusted_ca_bad>)), 3)
<ch_body_trusted_ca_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_trusted_ca_bad>
<ch_exts_trusted_ca_bad> ::= <ch_ext_len> <ext_ems> <ext_trusted_ca_bad> <ext_reneg>
where forall <c> in <ch_exts_trusted_ca_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_trusted_ca_bad> ::= <ext_trusted_ca_empty_dn> | <ext_trusted_ca_unassigned>
<ext_trusted_ca_empty_dn> ::= b'\x00\x03\x00\x05\x00\x03\x02\x00\x00'
<ext_trusted_ca_unassigned> ::= b'\x00\x03\x00\x05\x00\x03\x09\x00\x00'
# RFC 7250 4.1: client_certificate_type listing only X.509 (must be omitted)
<req_ch_init_client_cert_type_x509> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_client_cert_type_x509>
where forall <r> in <req_ch_init_client_cert_type_x509>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_client_cert_type_x509>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_client_cert_type_x509>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_client_cert_type_x509>)), 3)
<ch_body_client_cert_type_x509> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_client_cert_type_x509>
<ch_exts_client_cert_type_x509> ::= <ch_ext_len> <ext_ems> <ext_client_cert_type_x509> <ext_reneg>
where forall <c> in <ch_exts_client_cert_type_x509>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_client_cert_type_x509> ::= b'\x00\x13\x00\x02\x01\x00'
# RFC 7250 4.1: server_certificate_type listing only X.509 (must be omitted)
<req_ch_init_server_cert_type_x509> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_server_cert_type_x509>
where forall <r> in <req_ch_init_server_cert_type_x509>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_server_cert_type_x509>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_server_cert_type_x509>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_server_cert_type_x509>)), 3)
<ch_body_server_cert_type_x509> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_server_cert_type_x509>
<ch_exts_server_cert_type_x509> ::= <ch_ext_len> <ext_ems> <ext_server_cert_type_x509> <ext_reneg>
where forall <c> in <ch_exts_server_cert_type_x509>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_server_cert_type_x509> ::= b'\x00\x14\x00\x02\x01\x00'
# RFC 7301 3.1: ALPN ProtocolNameList with an empty or a truncated ProtocolName
<req_ch_init_alpn_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_alpn_bad>
where forall <r> in <req_ch_init_alpn_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_alpn_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_alpn_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_alpn_bad>)), 3)
<ch_body_alpn_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_alpn_bad>
<ch_exts_alpn_bad> ::= <ch_ext_len> <ext_ems> <ext_alpn_bad> <ext_reneg>
where forall <c> in <ch_exts_alpn_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_alpn_bad> ::= <ext_type_alpn> <alpn_bad_body>
<alpn_bad_body> ::= b'\x00\x03\x00\x01\x00' | b'\x00\x05\x00\x03\x05' <byte>{2}
# RFC 9146 3: connection_id extension whose extension_data is not a ConnectionId (empty)
<req_ch_init_cid_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_cid_bad>
where forall <r> in <req_ch_init_cid_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cid_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_cid_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_cid_bad>)), 3)
<ch_body_cid_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_cid_bad>
<ch_exts_cid_bad> ::= <ch_ext_len> <ext_ems> <ext_cid_bad> <ext_reneg>
where forall <c> in <ch_exts_cid_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_cid_bad> ::= <ext_type_cid> b'\x00\x00'
# RFC 6066 8: status_request whose id-pkix-ocsp-nonce is not an OCTET STRING in an OCTET STRING
<req_ch_init_status_nonce_bad> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_status_nonce_bad>
where forall <r> in <req_ch_init_status_nonce_bad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_status_nonce_bad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_status_nonce_bad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_status_nonce_bad>)), 3)
<ch_body_status_nonce_bad> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_status_nonce_bad>
<ch_exts_status_nonce_bad> ::= <ch_ext_len> <ext_ems> <ext_status_nonce_bad> <ext_reneg>
where forall <c> in <ch_exts_status_nonce_bad>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_status_nonce_bad> ::= <ext_type_status_request> b'\x00\x1e\x01\x00\x00\x00\x19\x30\x17\x30\x15\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x02\x04\x08' <byte>{8}
# RFC 6066 3: a server name the server does not know (a value the server checks against its configuration)
<req_ch_init_sni_unknown> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_sni_unknown>
where forall <r> in <req_ch_init_sni_unknown>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_sni_unknown>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_sni_unknown>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_sni_unknown>)), 3)
<ch_body_sni_unknown> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_sni_unknown>
<ch_exts_sni_unknown> ::= <ch_ext_len> <ext_ems> <ext_sni_unknown> <ext_reneg>
where forall <c> in <ch_exts_sni_unknown>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_sni_unknown> ::= <ext_type_sni> <ext_len> <sni_list_len> <sni_name_type> <sni_name_len> <sni_host_unknown>
where forall <e> in <ext_sni_unknown>: <e>.<ext_len> == be(len(bytes(<e>)) - 4, 2) and <e>.<sni_list_len> == be(len(bytes(<e>)) - 6, 2) and <e>.<sni_name_len> == be(len(bytes(<e>.<sni_host_unknown>)), 2)
<sni_host_unknown> ::= <sni_unknown_a> | <sni_unknown_b>
<sni_unknown_a> ::= b'unknown.invalid'
<sni_unknown_b> ::= b'nosuchhost.example.invalid'
# RFC 7301 3.2: ALPN protocols the server does not support (a value the server checks against its configuration)
<req_ch_init_alpn_unknown> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_alpn_unknown>
where forall <r> in <req_ch_init_alpn_unknown>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_alpn_unknown>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_alpn_unknown>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_alpn_unknown>)), 3)
<ch_body_alpn_unknown> ::= <ch_version> <ch_random> <ch_sid> <ch_cookie_empty> <cs_vec_psk_s> <ch_compression> <ch_exts_alpn_unknown>
<ch_exts_alpn_unknown> ::= <ch_ext_len> <ext_ems> <ext_alpn_unknown> <ext_reneg>
where forall <c> in <ch_exts_alpn_unknown>: <c>.<ch_ext_len> == be(len(bytes(<c>)) - 2, 2)
<ext_alpn_unknown> ::= <ext_type_alpn> b'\x00\x0e\x00\x0c\x0bnosuchproto'

# record-length violation (RFC 6347 4.1.1 / 4.2.3): the record claims more bytes than the datagram holds
<req_ch_init_reclen> ::= <ct_handshake> <rec_version> <epoch0> <rec_seq0_first> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_init>
where forall <r> in <req_ch_init_reclen>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_init>)) + 16, 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_init>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_init>)), 3)

# second ClientHello with a cookie that is not the one of the HelloVerifyRequest (RFC 6347 4.2.1)
<req_ch_cookie_wrong> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_cookie_wrong>
where forall <r> in <req_ch_cookie_wrong>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie_wrong>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie_wrong>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie_wrong>)), 3)
<ch_body_cookie_wrong> ::= <ch2_version> <ch2_random> <ch2_sid> <ch_cookie_wrong> <ch2_cs> <ch2_comp> <ch2_ext>
<ch_cookie_wrong> ::= <ch_cookie_len> <ch_cookie_wrong_bytes>
<ch_cookie_wrong_bytes> ::= <byte>{n(<ch_cookie_len>)}
# second ClientHello that does not repeat the random of the first one (RFC 6347 4.2.1)
<req_ch_cookie_changed> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <hs_hdr_c> <ch_body_cookie_changed>
where forall <r> in <req_ch_cookie_changed>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch_body_cookie_changed>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<ch_body_cookie_changed>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<ch_body_cookie_changed>)), 3)
<ch_body_cookie_changed> ::= <ch2_version> <ch_random> <ch2_sid> <ch_cookie> <ch2_cs> <ch2_comp> <ch2_ext>

# plaintext records that break a record-layer requirement (RFC 5246 6, 6.2.1, 7.2.2; RFC 6347 4.1.2.7): the record is discarded (silence, timer) or answered with a fatal alert
<ex_rec_bad> ::= <TimerControl:tm_start> <Client:req_rec_bad> <rsp_rec_any>
<req_rec_bad> ::= <req_alert_reserved> | <req_rec_zero_len> | <req_rec_overlen> | <req_rec_over14> | <req_rec_over14k> | <req_appdata_early>
# RFC 5246 6.2.1: a TLSPlaintext fragment longer than 2^14 (record_overflow); RFC 5246 6.2.2: longer than 2^14 + 1024
<req_rec_over14> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len_over14> <junk_over14>
<rec_len_over14> ::= <byte>{2}
<junk_over14> ::= r'[A-Z]+' := 'A' * (2**14 + 1)
where forall <r> in <req_rec_over14>: <r>.<rec_len_over14> == be(len(bytes(<r>.<junk_over14>)), 2)
# TODO: RFC 5246 6.2.1 / count fields drive computed repetitions: the junk of <junk_over14>, <junk_over14k> and <junk_over_enc> is one regex terminal with a generator, not `<byte>{n(<rec_len_over14>)}`:
#   16385 / 17409 / 18433 separate <byte> nodes (3 tree nodes each) took 3.5-7 s to generate per request in dev runs (wolfSSL: the 3 s timer expired during generation, UNEXPECTED_PARTY); the single terminal takes < 0.3 s.
<req_rec_over14k> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len_over14k> <junk_over14k>
<rec_len_over14k> ::= <byte>{2}
<junk_over14k> ::= r'[A-Z]+' := 'A' * (2**14 + 1025)
where forall <r> in <req_rec_over14k>: <r>.<rec_len_over14k> == be(len(bytes(<r>.<junk_over14k>)), 2)
<rsp_rec_any> ::= <Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_cookie>
# RFC 5246 7.4 / 6: application data before the handshake is complete (epoch 0)
<req_appdata_early> ::= <ct_app> <ver_12> <epoch0> <rec_seq0> b'\x00\x05' b'hello'
# the same invalid records in every other handshake state (each state returns to itself after silence)
<ex_misc_psk> ::= <TimerControl:tm_start> <Client:req_misc_psk> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_misc_ecdhe_psk> ::= <TimerControl:tm_start> <Client:req_misc_ecdhe_psk> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_misc_ecdhe> ::= <TimerControl:tm_start> <Client:req_misc_ecdhe> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_misc_ecdhe_cr> ::= <TimerControl:tm_start> <Client:req_misc_ecdhe_cr> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_misc_psk> ::= <req_rec_bad>
<req_misc_ecdhe_psk> ::= <req_rec_bad>
<req_misc_ecdhe> ::= <req_rec_bad>
<req_misc_ecdhe_cr> ::= <req_rec_bad>
# ChangeCipherSpec with a value other than 1 (<ex_ccs_bad>) is an invalid record: silent discard or a FATAL alert only (RFC 6347 4.1.2.7: alerts generated for invalid records MUST be fatal, so the warning close_notify is no accepted reply there).
# ChangeCipherSpec at a place where the server does not expect it, or with a value other than 1 (RFC 5246 7.1): the session ends (the server's reaction is not mandated except by RFC 6347 4.1.2.7: discard, or a fatal alert; the closure alert close_notify (RFC 5246 7.2.1), which wolfSSL sends before it closes, is accepted too; every other warning alert is a violation)
<ex_ccs_early> ::= <TimerControl:tm_start> <Client:req_ccs_early> (<Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_ccs_bad> ::= <TimerControl:tm_start> <Client:req_ccs_bad> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_ccs_early> ::= <ct_ccs> <ver_12> <epoch0> <rec_seq0> b'\x00\x01' b'\x01'
<req_ccs_bad> ::= <ct_ccs> <ver_12> <epoch0> <rec_seq0> b'\x00\x01' <ccs_bad_value>
<ccs_bad_value> ::= b'\x00' | r'[\x02-\x7f]'
<req_alert_reserved> ::= <ct_alert> <ver_12> <epoch0> <rec_seq0> b'\x00\x02' <al_fatal> <ad_reserved>
<ad_reserved> ::= <ad_no_certificate_reserved> | <ad_decryption_failed_reserved> | <ad_export_restriction_reserved>
<ad_decryption_failed_reserved> ::= b'\x15'
<ad_no_certificate_reserved> ::= b'\x29'
<ad_export_restriction_reserved> ::= b'\x3c'
# RFC 5246 6: an undefined record content type: the mandatory reaction is an unexpected_message alert, which RFC 6347 4.1.2.7 lets the server replace by silent discard (an alert must be fatal)
<ex_rec_bad_type> ::= <TimerControl:tm_start> <Client:req_rec_bad_type> (<Server:rsp_alert_unexpected> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<rsp_alert_unexpected> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <ad_unexpected_message>
<req_rec_bad_type> ::= <ct_undefined> <ver_12> <epoch0> <rec_seq0> b'\x00\x01' b'\x00'
<ct_undefined> ::= r'[\x1a-\x7f]'
<req_rec_zero_len> ::= <ct_zero> <ver_12> <epoch0> <rec_seq0> b'\x00\x00'
<ct_zero> ::= <ct_handshake> | <ct_ccs> | <ct_alert>
<req_rec_overlen> ::= <ct_alert> <ver_12> <epoch0> <rec_seq0> b'\x00\x10' b'\x02\x28'

# established: a record with a failing MAC / AEAD tag (RFC 6347 4.1.2.1, 4.1.2.7, RFC 5246 6.2.3.3, RFC 5288 3, RFC 7366 3): it is discarded; an alert, if any, is fatal bad_record_mac
# RFC 6347 4.2.7: a new alert is generated if the offending record is received again: after the server's alert the client sends the offending record again (<ex_appdata_bad_again>): a new alert, the same alert or silence are accepted
# the repeated record still decrypts invalidly: an alert sent for it is again the fatal bad_record_mac (RFC 5246 7.2.2, 6.2.3.2, 6.2.3.3; RFC 6347 4.1.2.7: fatal); silence is accepted
<ex_appdata_bad_again> ::= <TimerControl:tm_start> <Client:req_appdata_bad_again> (<Server:rsp_enc_alert_badrec> <TimerControl:tm_cancel> <st_closed> | <Server:rsp_alert_badrec> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<rsp_alert_badrec> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_fatal> <ad_bad_record_mac>
<req_appdata_bad_again> ::= <req_appdata_bad_mac>
<ex_appdata_bad> ::= <TimerControl:tm_start> <Client:req_appdata_bad> (<Server:rsp_enc_alert_badrec> <TimerControl:tm_cancel> <ex_appdata_bad_again> | <TimerEvent:tm_expired> <st_established>)
# the invalid protected records, one request nonterminal each: wrong MAC / tag, wrong padding byte (valid MAC), CBC fragment that is not a multiple of the block length,
# full-length MAC after truncated_hmac was negotiated (RFC 6347 4.1.2.7: the record is discarded, or answered with a fatal alert)
<req_appdata_bad> ::= <req_appdata_bad_mac> | <req_appdata_bad_pad> | <req_appdata_bad_unaligned> | <req_appdata_bad_fullmac>
<req_appdata_bad_mac> ::= <enc_rec_app_bad>
<req_appdata_bad_pad> ::= <enc_rec_app_pad>
# RFC 6347 4.1.1: several records in one datagram: two protected application_data records (the second record's sequence number follows the first's)
<ex_appdata_two> ::= <TimerControl:tm_start> <Client:req_appdata_two> (<Server:rsp_enc_app>+ <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_two> ::= <enc_rec_app> <enc_rec_app_second>
<enc_rec_app_second> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_second>)
<plain_rec_app_second> ::= <ct_app> <ver_12> <epoch1> <rec_seq1_next> <app_record_body> := S.dec_rec(<enc_rec_app_second>)
<rec_seq1_next> ::= <byte>{6} := be(S.rec_seq(1) + 1, 6)
<req_appdata_bad_unaligned> ::= <enc_rec_app_unaligned>
<req_appdata_bad_fullmac> ::= <enc_rec_app_fullmac>
<enc_rec_app_pad> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_pad(<plain_rec_app_pad>)
<plain_rec_app_pad> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_pad>)
<enc_rec_app_unaligned> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_unaligned(<plain_rec_app_unaligned>)
<plain_rec_app_unaligned> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_unaligned>)
<enc_rec_app_fullmac> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_fullmac(<plain_rec_app_fullmac>)
<plain_rec_app_fullmac> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_fullmac>)
# RFC 5246 6.2.3: a protected record longer than 2^14 + 2048 (the fragment is junk, its length is what the server checks first). The spec makes no reaction mandatory (RFC 5246 7.2.2:
# record_overflow, always fatal; RFC 6347 4.1.2.7: silent discard): the exchange accepts silence or any fatal alert.
<ex_appdata_over> ::= <TimerControl:tm_start> <Client:req_appdata_over> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_over> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <rec_len_over_enc> <junk_over_enc>
<rec_len_over_enc> ::= <byte>{2}
<junk_over_enc> ::= r'[A-Z]+' := 'A' * (2**14 + 2049)
where forall <r> in <req_appdata_over>: <r>.<rec_len_over_enc> == be(len(bytes(<r>.<junk_over_enc>)), 2)
<enc_rec_app_bad> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_bad(<plain_rec_app_bad>)
<plain_rec_app_bad> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_bad>)
# established: a record that repeats the sequence number of the previous record (RFC 6347 4.1.2.6, optional anti-replay): every reply the spec allows is accepted
# RFC 6066 4 (C100): the client MUST NOT send a fragment larger than the negotiated max_fragment_length. <req_appdata_mfl_over> is a valid protected application_data record whose plaintext is one byte longer than the length
# the ServerHello echoed (S.mfl_junk(): S.mfl_neg + 1 bytes for 2^9, 2^10, 2^11); in a session without an echo (or with 2^12) S.mfl_junk() gives 16 bytes, so the record is an ordinary one. The spec makes no reaction mandatory: the server echoes, answers with a fatal alert
# (record_overflow) or stays silent.
<ex_appdata_mfl_over> ::= <TimerControl:tm_start> <Client:req_appdata_mfl_over> (<Server:rsp_enc_app>+ <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_mfl_over> ::= <enc_rec_app_mflo>
<enc_rec_app_mflo> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_mflo>)
<plain_rec_app_mflo> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <mflo_len> <mflo_data> := S.dec_rec(<enc_rec_app_mflo>)
<mflo_len> ::= <byte>{2}
<mflo_data> ::= r'[A-Z]+' := S.mfl_junk()
where forall <r> in <plain_rec_app_mflo>: <r>.<mflo_len> == be(len(bytes(<r>.<mflo_data>)), 2)
# RFC 5246 6.2.3.2: a valid CBC record with a padding longer than the minimum (any length up to 255 that fills the block; the server strips it by its value); the other suites have no padding
<ex_appdata_longpad> ::= <TimerControl:tm_start> <Client:req_appdata_longpad> (<Server:rsp_enc_app> <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_longpad> ::= <enc_rec_app_longpad>
<enc_rec_app_longpad> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_longpad(<plain_rec_app_longpad>)
<plain_rec_app_longpad> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_longpad>)
# ---- RFC 9146: the association uses a connection id for the records the client sends (the ServerHello carried a non-empty connection_id) ----
<st_psk_cid> ::= <ex_psk_finish_cid> | <ex_psk_bad_finished> | <ex_alert_plain> | <ex_unsol_hs_alert_psk_cid> | <ex_unsol_hs_hr_psk_cid> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_ecdhe_cid> ::= <ex_ecdhe_finish_cid> | <ex_ecdhe_bad_finished> | <ex_alert_plain> | <ex_unsol_hs_alert_ecdhe_cid> | <ex_unsol_hs_hr_ecdhe_cid> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_ecdhe_psk_cid> ::= <ex_ecdhe_psk_finish_cid> | <ex_ecdhe_psk_bad_finished> | <ex_alert_plain> | <ex_unsol_hs_alert_ecdhe_psk_cid> | <ex_unsol_hs_hr_ecdhe_psk_cid> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<st_ecdhe_cr_cid> ::= <ex_cke_no_cert> | <ex_alert_plain> | <ex_unsol_hs_alert_ecdhe_cr_cid> | <ex_unsol_hs_hr_ecdhe_cr_cid> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<ex_psk_finish_cid> ::= <Client:req_cke_psk> <Client:req_ccs> <Client:req_fin_cid> <flight6_or_alert_cid>
<ex_ecdhe_finish_cid> ::= <Client:req_cke_ecdhe> <Client:req_ccs> <Client:req_fin_cid> <flight6_or_alert_cid>
<ex_ecdhe_psk_finish_cid> ::= <Client:req_cke_ecdhe_psk> <Client:req_ccs> <Client:req_fin_cid> <flight6_or_alert_cid>
<flight6_or_alert_cid> ::= <flight6> <st_established_cid> | <Server:rsp_alert_fatal_any> <st_closed>
<st_established_cid> ::= <ex_appdata_cid> | <ex_cid_nofmt> | <ex_cid_macmis> | <ex_cid_badtag> | <ex_close_cid> | <ex_unsol_close_cid> | <ex_unsol_hello_request_cid> | <ex_unsol_warning_cid> | <ex_unsol_app_cid>
# the messages the server sends on its own initiative between two exchanges (as in <st_established>): HelloRequest (RFC 5246 7.4.1.1) with the client's refusal, the warning no_renegotiation (RFC 5746 4.2), in the CID format of the client's records;
# the server's own records have the format of the client's connection_id extension (empty in this grammar: the RFC 6347 format)
<ex_unsol_hello_request_cid> ::= <Server:rsp_enc_hello_request> <Client:req_alert_no_reneg_cid> <st_established_cid>
<req_alert_no_reneg_cid> ::= <enc_rec_alert_noreneg_cid>
<enc_rec_alert_noreneg_cid> ::= <ct_cid> <ver_12> <epoch1> <seq48> <cid_rest> := S.enc_rec(<plain_rec_alert_noreneg_cid>)
<plain_rec_alert_noreneg_cid> ::= <ct_alert> <ver_12> <epoch1> <rec_seq1> b'\x00\x02' <al_warning> <ad_no_renegotiation> := S.dec_rec(<enc_rec_alert_noreneg_cid>)
<ex_unsol_warning_cid> ::= <Server:rsp_enc_alert_warn> <st_established_cid>
<ex_unsol_app_cid> ::= <Server:rsp_enc_app> <st_established_cid>
# valid application data in the tls12_cid format (S.encrypt: DTLSInnerPlaintext, CID, the additional data / MAC input of RFC 9146 5)
<ex_appdata_cid> ::= <TimerControl:tm_start> <Client:req_appdata_cid> (<Server:rsp_enc_app> <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established_cid> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established_cid>)
# RFC 9146 3: a record in the RFC 6347 format (its own content type, no CID) on an association that uses a CID is invalid and is discarded (RFC 6347 4.1.2.7): silence or a fatal alert
<ex_cid_nofmt> ::= <TimerControl:tm_start> <Client:req_rec_cid_nofmt> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established_cid>)
<req_rec_cid_nofmt> ::= <enc_rec_app_nofmt>
<enc_rec_app_nofmt> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_nocid(<plain_rec_app_nofmt>)
<plain_rec_app_nofmt> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_nofmt>)
# RFC 9146 5: the CID MAC / additional_data computation MUST NOT be applied to a record whose content type is not tls12_cid. <req_rec_cid_macmis>: an application_data record in the RFC 6347 format (no CID in the header) protected with the CID computation
# (S.enc_rec_cidmac); a request of its own, apart from <req_rec_cid_nofmt> (ordinary RFC 6347 computation). Only in <st_established_cid> (the ServerHello showed a non-empty connection_id, so the CID computation is the one the association uses for tls12_cid records).
# The spec makes no reaction mandatory beyond discarding the invalid record (RFC 6347 4.1.2.7): a fatal alert or silence.
<ex_cid_macmis> ::= <TimerControl:tm_start> <Client:req_rec_cid_macmis> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established_cid>)
<req_rec_cid_macmis> ::= <enc_rec_app_cidmac>
<enc_rec_app_cidmac> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec_cidmac(<plain_rec_app_cidmac>)
<plain_rec_app_cidmac> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_cidmac>)
# RFC 9146 6: a tls12_cid record with a bad MAC / AEAD tag is silently discarded: no alert is accepted
<ex_cid_badtag> ::= <TimerControl:tm_start> <Client:req_rec_cid_badtag> <TimerEvent:tm_expired> <st_established_cid>
<req_rec_cid_badtag> ::= <enc_rec_app_cidbad>
<enc_rec_app_cidbad> ::= <ct_cid> <ver_12> <epoch1> <seq48> <cid_rest> := S.enc_rec_bad(<plain_rec_app_cidbad>)
<plain_rec_app_cidbad> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_cidbad>)
# The protected records of the client in the states with the suffix _cid have the RFC 9146 4 layout (outer type tls12_cid, the connection id the server chose in front of the length):
# the S converters build them (S._mk), <cid_rest> is the part after the sequence number: CID, length and the protected fragment (the length of the CID is the server's choice).
<cid_rest> ::= <byte>{8,600}
<req_fin_cid> ::= <enc_rec_fin_cid>
<enc_rec_fin_cid> ::= <ct_cid> <ver_12> <epoch1> <seq48> <cid_rest> := S.enc_rec(<plain_rec_fin_cid>)
<plain_rec_fin_cid> ::= <ct_handshake> <ver_12> <epoch1> <rec_seq1> b'\x00\x18' <fin_msg> := S.dec_rec(<enc_rec_fin_cid>)
<req_appdata_cid> ::= <enc_rec_app_cid>
<enc_rec_app_cid> ::= <ct_cid> <ver_12> <epoch1> <seq48> <cid_rest> := S.enc_rec(<plain_rec_app_cid>)
<plain_rec_app_cid> ::= <ct_app> <ver_12> <epoch1> <rec_seq1> <app_record_body> := S.dec_rec(<enc_rec_app_cid>)
<req_close_notify_cid> ::= <enc_rec_alert_cid>
<enc_rec_alert_cid> ::= <ct_cid> <ver_12> <epoch1> <seq48> <cid_rest> := S.enc_rec(<plain_rec_alert_cid>)
<plain_rec_alert_cid> ::= <ct_alert> <ver_12> <epoch1> <rec_seq1> b'\x00\x02' <al_warning> <ad_close_notify> := S.dec_rec(<enc_rec_alert_cid>)
<ex_close_cid> ::= <Client:req_close_notify_cid> <Server:rsp_enc_alert_end> <st_closed>
<ex_unsol_close_cid> ::= <Server:rsp_enc_alert_end> <Client:req_close_notify_cid> <st_closed>
<ex_appdata_replay> ::= <TimerControl:tm_start> <Client:req_appdata_replay> (<Server:rsp_enc_app> <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_replay> ::= <enc_rec_app_replay>
<enc_rec_app_replay> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_replay>)
<plain_rec_app_replay> ::= <ct_app> <ver_12> <epoch1> <rec_seq_replay> <app_record_body> := S.dec_rec(<enc_rec_app_replay>)
<rec_seq_replay> ::= <byte>{6} := be(S.replay_seq(), 6)
# established: a fatal alert of the client in a protected record (RFC 5246 7.2.2); the connection is closed afterwards
<ex_alert_enc> ::= <Client:req_alert_enc> <st_closed>
<req_alert_enc> ::= <enc_rec_alert_sent>
<enc_rec_alert_sent> ::= <ct_alert> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_alert_sent>)
<plain_rec_alert_sent> ::= <ct_alert> <ver_12> <epoch1> <rec_seq1> b'\x00\x02' <alert_pair> := S.dec_rec(<enc_rec_alert_sent>)


# ECDHE with an invalid ClientKeyExchange public value (RFC 8422 5.11): a point that is not on the curve (NIST curves) or the all-zero x25519 value; the server MUST abort the handshake:
# an alert, or silence (the abort of a server that does not answer), accepted
<ex_ecdhe_bad_point> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_bad_point> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_ecdhe_psk_bad_point> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_psk_bad_point> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_cke_ecdhe_bad_point> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_ecdhe_bad_body>
where forall <r> in <req_cke_ecdhe_bad_point>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_bad_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_bad_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_bad_body>)), 3)
<cke_ecdhe_bad_body> ::= <ec_point_len> <ec_point_bad>
<ec_point_bad> ::= <byte>{n(<ec_point_len>)} := S.bad_point()
<req_cke_ecdhe_psk_bad_point> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_ecdhe_psk_bad_body>
where forall <r> in <req_cke_ecdhe_psk_bad_point>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_psk_bad_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_psk_bad_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_psk_bad_body>)), 3)
<cke_ecdhe_psk_bad_body> ::= <psk_identity_len> <psk_identity> <ec_point_len> <ec_point_bad>
# ECDHE_PSK with an identity the server does not know (RFC 4279 2, RFC 5489 2): the server may answer unknown_psk_identity, stay silent, or go on and fail at the Finished
<ex_ecdhe_psk_wrong_id> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_psk_wrong_id> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <Client:req_ccs> <TimerControl:tm_start> <Client:req_fin_bad> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> (<st_closed> | <ex_flight5_retx>)))
<req_cke_ecdhe_psk_wrong_id> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_ecdhe_psk_wrong_body>
where forall <r> in <req_cke_ecdhe_psk_wrong_id>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_psk_wrong_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_psk_wrong_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_psk_wrong_body>)), 3)
<cke_ecdhe_psk_wrong_body> ::= <wrong_identity_len_e> <wrong_identity_e> <ec_point_len> <ec_point>
where forall <b> in <cke_ecdhe_psk_wrong_body>: <b>.<wrong_identity_len_e> == be(len(bytes(<b>.<wrong_identity_e>)), 2)
<wrong_identity_len_e> ::= <byte>{2}
<wrong_identity_e> ::= <wrong_identity_a> | <wrong_identity_b>
<wrong_identity_a> ::= b'Unknown_identity'
<wrong_identity_b> ::= b'x'


# ---- records of another epoch, stale handshake messages (RFC 6347 4.1, 4.2.2, 4.2.4) ----
# Between its ChangeCipherSpec and its Finished the client may send a record of the old epoch (RFC 6347 4.1: until the handshake has completed implementations MUST accept packets from the old
# epoch): a retransmitted ClientKeyExchange whose message_seq is below the server's next_receive_seq (RFC 6347 4.2.2: it MUST be discarded; the Finished that follows is accepted), or a record of a future epoch (discarded or buffered).
<req_epoch_extra> ::= <req_rec_future_epoch>
# RFC 6347 4.2.2 (F16): a handshake message whose message_seq is ahead of next_receive_seq SHOULD be queued but MAY be discarded: the spec makes no reaction mandatory (silence through the timer, a fatal alert); the handshake does not go on
<ex_psk_cke_ahead> ::= <TimerControl:tm_start> <Client:req_cke_psk_ahead> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_ecdhe_cke_ahead> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_ahead> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<ex_ecdhe_psk_cke_ahead> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_psk_ahead> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_cke_psk_ahead> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_ahead> <cke_psk_body>
<req_cke_ecdhe_ahead> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_ahead> <cke_ecdhe_body>
<req_cke_ecdhe_psk_ahead> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_ahead> <cke_ecdhe_psk_body>
<hs_hdr_ahead> ::= <hs_len> <hs_mseq_ahead> <hs_foff0> <hs_flen>
<hs_mseq_ahead> ::= <byte>{2} := be(S.hs_seq + random.randint(1, 5), 2)
where forall <r> in <req_cke_psk_ahead>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_psk_body>)), 2) and <r>.<hs_hdr_ahead>.<hs_len> == be(len(bytes(<r>.<cke_psk_body>)), 3) and <r>.<hs_hdr_ahead>.<hs_flen> == be(len(bytes(<r>.<cke_psk_body>)), 3)
where forall <r> in <req_cke_ecdhe_ahead>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_body>)), 2) and <r>.<hs_hdr_ahead>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_body>)), 3) and <r>.<hs_hdr_ahead>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_body>)), 3)
where forall <r> in <req_cke_ecdhe_psk_ahead>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_ecdhe_psk_body>)), 2) and <r>.<hs_hdr_ahead>.<hs_len> == be(len(bytes(<r>.<cke_ecdhe_psk_body>)), 3) and <r>.<hs_hdr_ahead>.<hs_flen> == be(len(bytes(<r>.<cke_ecdhe_psk_body>)), 3)
<req_cke_stale> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_key_exchange> <hs_hdr_stale> <cke_stale_body>
<hs_hdr_stale> ::= <hs_len> <hs_mseq_stale> <hs_foff0> <hs_flen>
<hs_mseq_stale> ::= <byte>{2} := be(S.stale_mseq(), 2)
<cke_stale_body> ::= <byte>+ := S.cke_bytes()
where forall <r> in <req_cke_stale>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_stale_body>)), 2) and <r>.<hs_hdr_stale>.<hs_len> == be(len(bytes(<r>.<cke_stale_body>)), 3) and <r>.<hs_hdr_stale>.<hs_flen> == be(len(bytes(<r>.<cke_stale_body>)), 3)
<req_rec_future_epoch> ::= <ct_handshake> <ver_12> <epoch_future> b'\x00\x00\x00\x00\x00\x00' b'\x00\x10' <byte>{16}
<epoch_future> ::= b'\x00\x02'

# ---- ECDHE_PSK: a ClientKeyExchange in the plain psk case (identity only) breaks RFC 5489 2 (the ec_diffie_hellman_psk case is mandatory) ----
<ex_ecdhe_psk_cke_psk_case> ::= <TimerControl:tm_start> <Client:req_cke_ecdhe_psk_plain> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)
<req_cke_ecdhe_psk_plain> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_client_key_exchange> <hs_hdr_c> <cke_psk_body>
where forall <r> in <req_cke_ecdhe_psk_plain>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cke_psk_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cke_psk_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cke_psk_body>)), 3)

# ---- CertificateVerify whose hash/signature pair fits the certificate key but is not in CertificateRequest.supported_signature_algorithms (RFC 5246 7.4.8) ----
<ex_cert_client_bad_cvlist> ::= <Client:req_cert_client_nl> (<Server:rsp_alert_fatal> <st_closed> | <Client:req_cke_ecdhe_nl> <TimerControl:tm_start> <Client:req_cert_verify_nl> (<Server:rsp_alert_fatal> <TimerControl:tm_cancel> <st_closed> | <Client:req_ccs_nl> <Client:req_fin_nl> <rsp_cert_bad_end>))
<req_cert_client_nl> ::= <req_cert_client>
<req_cke_ecdhe_nl> ::= <req_cke_ecdhe>
<req_ccs_nl> ::= <req_ccs>
<req_fin_nl> ::= <req_fin>
<req_cert_verify_nl> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_verify> <hs_hdr_c> <cv_body_nl>
where forall <r> in <req_cert_verify_nl>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cv_body_nl>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cv_body_nl>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cv_body_nl>)), 3)
<cv_body_nl> ::= <cv_pair_nl> <cv_sig_len> <cv_sig_nl>
where forall <b> in <cv_body_nl>: <b>.<cv_sig_len> == be(len(bytes(<b>.<cv_sig_nl>)), 2)
<cv_pair_nl> ::= <byte>{2} := S.cv_pair('nolist')
<cv_sig_nl> ::= <byte>+ := S.cv_sig('nolist')

# ---- established: application data, sequence numbers and record sizes ----
# TODO: a valid protected record longer than 4096 bytes (RFC 6066 4, C100: longer than the largest negotiable max_fragment_length, 2^12) is not offered; <ex_appdata_mfl_over> exceeds 2^9, 2^10 and 2^11 (513, 1025, 2049 bytes), and a 2^12 negotiation gets an ordinary record. Measured in dev run 2 (Mbed TLS, session 148):
# generating it (4300 <byte> nodes of the converter result) took 3.3 s after <tm_start>, so the 3 s timer expired before the request was sent and the exchange no longer parsed.
# <ex_appdata_over> sends a junk record of 2^14 + 2049 bytes instead (one regex terminal, fast).
# RFC 6347 4.1.2.6 (replay window): the sequence number of an epoch-1 record that skips numbers (<req_appdata_seq_gap>, inside the window), is far ahead of the window (<req_appdata_seq_ahead>),
# was never used and lies inside the window (<req_appdata_seq_old>) or left of it (<req_appdata_seq_left>); the spec makes the discard of a replayed or too old record optional: every reply is accepted
<ex_appdata_seq> ::= <TimerControl:tm_start> <Client:req_appdata_seq> (<Server:rsp_enc_app> <Server:rsp_enc_alert_end>? <TimerControl:tm_cancel> <st_established> | <Server:rsp_enc_alert_end> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_appdata_seq> ::= <req_appdata_seq_gap> | <req_appdata_seq_ahead> | <req_appdata_seq_old> | <req_appdata_seq_left>
<req_appdata_seq_gap> ::= <enc_rec_app_gap>
<enc_rec_app_gap> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_gap>)
<plain_rec_app_gap> ::= <ct_app> <ver_12> <epoch1> <rec_seq_gap> <app_record_body> := S.dec_rec(<enc_rec_app_gap>)
<rec_seq_gap> ::= <byte>{6} := be(S.seq_gap(), 6)
<req_appdata_seq_ahead> ::= <enc_rec_app_ahead>
<enc_rec_app_ahead> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_ahead>)
<plain_rec_app_ahead> ::= <ct_app> <ver_12> <epoch1> <rec_seq_ahead> <app_record_body> := S.dec_rec(<enc_rec_app_ahead>)
<rec_seq_ahead> ::= <byte>{6} := be(S.seq_ahead(), 6)
<req_appdata_seq_old> ::= <enc_rec_app_old>
<enc_rec_app_old> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_old>)
<plain_rec_app_old> ::= <ct_app> <ver_12> <epoch1> <rec_seq_old> <app_record_body> := S.dec_rec(<enc_rec_app_old>)
<rec_seq_old> ::= <byte>{6} := be(S.seq_old(), 6)
<req_appdata_seq_left> ::= <enc_rec_app_left>
<enc_rec_app_left> ::= <ct_app> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_app_left>)
<plain_rec_app_left> ::= <ct_app> <ver_12> <epoch1> <rec_seq_left> <app_record_body> := S.dec_rec(<enc_rec_app_left>)
<rec_seq_left> ::= <byte>{6} := be(S.seq_left(), 6)

# established: protected records that break a record-layer requirement
# RFC 5246 6.2.1: zero-length fragments of handshake, alert and change_cipher_spec records MUST NOT be sent (no mandatory reaction: silence, or a fatal alert if one is sent)
<ex_rec_bad_enc> ::= <TimerControl:tm_start> <Client:req_rec_zero_enc> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_rec_zero_enc> ::= <enc_rec_zero>
<enc_rec_zero> ::= <ct_zero> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_zero>)
<plain_rec_zero> ::= <ct_zero> <ver_12> <epoch1> <rec_seq1> b'\x00\x00' := S.dec_rec(<enc_rec_zero>)
# RFC 5246 6: a protected record of an undefined content type: unexpected_message (fatal) or silent discard
<ex_rec_bad_type_enc> ::= <TimerControl:tm_start> <Client:req_rec_type_enc> (<Server:rsp_enc_alert_unexpected> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_rec_type_enc> ::= <enc_rec_type>
<enc_rec_type> ::= <ct_undefined> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_type>)
<plain_rec_type> ::= <ct_undefined> <ver_12> <epoch1> <rec_seq1> b'\x00\x01' b'\x00' := S.dec_rec(<enc_rec_type>)
<rsp_enc_alert_unexpected> ::= <rsp_enc_alert>
where forall <a> in <rsp_enc_alert_unexpected>: enc_alert_is(<a>, 2, 10)
# RFC 9146 3 (C28): a record of content type tls12_cid when no CID is in use for the client-to-server direction (the tested servers' ServerHellos carry no non-empty connection_id): the spec
# makes no reaction mandatory (silence or a fatal alert)
<ex_rec_cid_none> ::= <TimerControl:tm_start> <Client:req_rec_cid_none> (<Server:rsp_alert_fatal_any> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_established>)
<req_rec_cid_none> ::= <ct_cid> <ver_12> <epoch1> <rec_seq1> <rec_len_cid> <cid_junk>
<ct_cid> ::= b'\x19'
<rec_len_cid> ::= <byte>{2}
<cid_junk> ::= <byte>{16,48}
where forall <r> in <req_rec_cid_none>: <r>.<rec_len_cid> == be(len(bytes(<r>.<cid_junk>)), 2)

# ---- messages the server sends on its own initiative in <st_established> (RFC 5246 7.2.1, 7.4.1.1), each with a valid reply ----
# a closure alert or a fatal alert ends the connection; the other party answers a close_notify with its own (RFC 5246 7.2.1)
# RFC 5246 7.4.1.1 / 7.2.2, RFC 6347 4.2.4: messages the server sends on its own initiative between two exchanges of a handshake state: a warning alert (<rsp_alert_open_warning>, not a closure) or a plain HelloRequest
# (<rsp_hello_request_plain>: a HelloRequest outside the established state is to be ignored, and it is not part of the Finished transcript, `chk('C165')`); the state goes on as before.
<ex_unsol_hs_alert_cookie> ::= <Server:rsp_alert_open_warning> <st_cookie>
# <st_init> after an exchange that ended in silence (<tm_expired> of <ex_ch_init_declen>, <ex_ch_init_reclen>, <ex_ch_init_violating>): between two exchanges, so the shared unsolicited server messages are accepted like in the other handshake states
<st_init_after> ::= <st_init> | <ex_unsol_hs_alert_init> | <ex_unsol_hs_hr_init> | <ex_unsol_hs_close> | <ex_unsol_hs_end>
<ex_unsol_hs_alert_init> ::= <Server:rsp_alert_open_warning> <st_init_after>
<ex_unsol_hs_hr_init> ::= <Server:rsp_hello_request_plain> <st_init_after>
<ex_unsol_hs_hr_cookie> ::= <Server:rsp_hello_request_plain> <st_cookie>
<ex_unsol_hs_alert_psk> ::= <Server:rsp_alert_open_warning> <st_psk>
<ex_unsol_hs_hr_psk> ::= <Server:rsp_hello_request_plain> <st_psk>
<ex_unsol_hs_alert_ecdhe_psk> ::= <Server:rsp_alert_open_warning> <st_ecdhe_psk>
<ex_unsol_hs_hr_ecdhe_psk> ::= <Server:rsp_hello_request_plain> <st_ecdhe_psk>
<ex_unsol_hs_alert_ecdhe> ::= <Server:rsp_alert_open_warning> <st_ecdhe>
<ex_unsol_hs_hr_ecdhe> ::= <Server:rsp_hello_request_plain> <st_ecdhe>
<ex_unsol_hs_alert_ecdhe_cr> ::= <Server:rsp_alert_open_warning> <st_ecdhe_cr>
<ex_unsol_hs_hr_ecdhe_cr> ::= <Server:rsp_hello_request_plain> <st_ecdhe_cr>
<ex_unsol_hs_alert_ecdhe_cr_cu> ::= <Server:rsp_alert_open_warning> <st_ecdhe_cr_cu>
<ex_unsol_hs_hr_ecdhe_cr_cu> ::= <Server:rsp_hello_request_plain> <st_ecdhe_cr_cu>
<rsp_hello_request_plain> ::= <hs_rec_hdr_r> b'\x00' <hs_hdr_r>
<ex_cookie_nouncomp_1> ::= <Client:req_ch_cookie_nouncomp> (<Server:rsp_alert_illegal_parameter> | <Server:rsp_alert_handshake_failure>) <st_closed>  # [PFB-DTLS-C3] see README.md
<ex_cookie_nouncomp_2> ::= <Client:req_ch_cookie_f1> (<Client:req_ch_cookie_f2_any> (<Server:rsp_alert_illegal_parameter> | <Server:rsp_alert_handshake_failure>) <st_closed> | <Server:rsp_hvr_frag1> <st_cookie_nouncomp> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md  # [PFB-DTLS-C3] see README.md
<ex_unsol_hs_alert_cookie_nouncomp> ::= <Server:rsp_alert_open_warning> <st_cookie_nouncomp>
<ex_unsol_hs_hr_cookie_nouncomp> ::= <Server:rsp_hello_request_plain> <st_cookie_nouncomp>
<ex_cookie_mfl_1> ::= <Client:req_ch_cookie_mfl> <rsp_ch2>  # [PFB-DTLS-C3] see README.md
<ex_cookie_mfl_2> ::= <Client:req_ch_cookie_f1> (<Client:req_ch_cookie_f2_any> <rsp_ch2> | <Server:rsp_hvr_frag1> <st_cookie_mfl> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md  # [PFB-DTLS-C3] see README.md
<ex_unsol_hs_alert_cookie_mfl> ::= <Server:rsp_alert_open_warning> <st_cookie_mfl>
<ex_unsol_hs_hr_cookie_mfl> ::= <Server:rsp_hello_request_plain> <st_cookie_mfl>
<ex_cookie_reneg_1> ::= <Client:req_ch_cookie_reneg> (<Server:rsp_alert_handshake_failure> <st_closed> | <flight_psk_reneg_ignored> <st_psk>)  # [PFB-DTLS-T2] see README.md
<flight_psk_reneg_ignored> ::= <rsp_sh_psk_reneg_ignored> <rsp_ske_hint>? <Server:rsp_shd>  # [PFB-DTLS-T2] see README.md
<rsp_sh_psk_reneg_ignored> ::= <rsp_sh_psk>  # [PFB-DTLS-T2] see README.md
where forall <x> in <rsp_sh_psk_reneg_ignored>: tolerated("renegotiation_info_unsupported")  # [PFB-DTLS-T2] see README.md
<ex_cookie_reneg_2> ::= <Client:req_ch_cookie_f1> (<Client:req_ch_cookie_f2_any> (<Server:rsp_alert_handshake_failure> <st_closed> | <flight_psk_reneg_ignored> <st_psk>) | <Server:rsp_hvr_frag1> <st_cookie_reneg> | <Server:rsp_alert_frag1> <st_closed>)  # [PFB-DTLS-T3] see README.md  # [PFB-DTLS-T2] see README.md
<ex_unsol_hs_alert_cookie_reneg> ::= <Server:rsp_alert_open_warning> <st_cookie_reneg>
<ex_unsol_hs_hr_cookie_reneg> ::= <Server:rsp_hello_request_plain> <st_cookie_reneg>
<ex_cookie_declen_1> ::= <TimerControl:tm_start> <Client:req_ch_cookie_declen> (<Server:rsp_alert_decode_error> <TimerControl:tm_cancel> <st_closed> | <Server:rsp_alert_declen_hf> <TimerControl:tm_cancel> <st_closed> | <TimerEvent:tm_expired> <st_closed>)  # [PFB-DTLS-T4] see README.md
<rsp_alert_declen_hf> ::= <rsp_alert_handshake_failure>  # [PFB-DTLS-T4] see README.md
where forall <x> in <rsp_alert_declen_hf>: tolerated("ch_length_handshake_failure")  # [PFB-DTLS-T4] see README.md
<ex_unsol_hs_alert_cookie_declen> ::= <Server:rsp_alert_open_warning> <st_cookie_declen>
<ex_unsol_hs_hr_cookie_declen> ::= <Server:rsp_hello_request_plain> <st_cookie_declen>
<ex_unsol_hs_alert_psk_cid> ::= <Server:rsp_alert_open_warning> <st_psk_cid>
<ex_unsol_hs_hr_psk_cid> ::= <Server:rsp_hello_request_plain> <st_psk_cid>
<ex_unsol_hs_alert_ecdhe_cid> ::= <Server:rsp_alert_open_warning> <st_ecdhe_cid>
<ex_unsol_hs_hr_ecdhe_cid> ::= <Server:rsp_hello_request_plain> <st_ecdhe_cid>
<ex_unsol_hs_alert_ecdhe_psk_cid> ::= <Server:rsp_alert_open_warning> <st_ecdhe_psk_cid>
<ex_unsol_hs_hr_ecdhe_psk_cid> ::= <Server:rsp_hello_request_plain> <st_ecdhe_psk_cid>
<ex_unsol_hs_alert_ecdhe_cr_cid> ::= <Server:rsp_alert_open_warning> <st_ecdhe_cr_cid>
<ex_unsol_hs_hr_ecdhe_cr_cid> ::= <Server:rsp_hello_request_plain> <st_ecdhe_cr_cid>
# RFC 5246 7.2.1: a close_notify the server sends on its own initiative in a handshake state; the client MUST respond with a close_notify of its own (RFC 5246 7.2.1)
<ex_unsol_hs_close> ::= <Server:rsp_alert_closure> <Client:req_close_notify_plain> <st_closed>
# RFC 5246 7.2.2: a fatal alert of the server on its own initiative ends the connection
<ex_unsol_hs_end> ::= <Server:rsp_alert_fatal> <st_closed>
<req_close_notify_plain> ::= <ct_alert> <ver_12> <epoch0> <rec_seq0> b'\x00\x02' <al_warning> <ad_close_notify>
<ex_unsol_close> ::= <Server:rsp_enc_alert_end> <Client:req_close_notify> <st_closed>
# HelloRequest (RFC 5246 7.4.1.1; it is not part of the handshake hashes: the party class never adds it to the transcript): the client refuses with the warning alert no_renegotiation (RFC 5746 4.2, RFC 5246 7.2.2)
# RFC 6347 4.2.4 (PREPARING from FINISHED): the client answers a HelloRequest with a ClientHello (a new handshake, <req_reneg>) or refuses with the warning no_renegotiation
<ex_unsol_hello_request> ::= <Server:rsp_enc_hello_request> (<Client:req_alert_no_reneg> <st_established> | <TimerControl:tm_start> <Client:req_reneg> <rsp_reneg_reply>)
# a protected warning alert other than close_notify does not close the connection (RFC 5246 7.2.2): no reply is due, the association stays in <st_established>
<ex_unsol_warning> ::= <Server:rsp_enc_alert_warn> <st_established>
# RFC 5246 7.3 / 6.2.1: the server may send application data on its own initiative once the handshake is complete
<ex_unsol_app> ::= <Server:rsp_enc_app> <st_established>
<rsp_enc_hello_request> ::= <ct_handshake> <rec_version> <epoch_enc> <seq48> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte> | <ct_cid> <rec_version> <epoch_enc> <seq48> <cid_r> <rec_len> <byte>{minus(<rec_len>, 1)} <last_byte>
where forall <m> in <rsp_enc_hello_request>: enc_hs_is(<m>, 0)
<req_alert_no_reneg> ::= <enc_rec_alert_noreneg>
<enc_rec_alert_noreneg> ::= <ct_alert> <ver_12> <epoch1> <seq48> <rec_len> <byte>{n(<rec_len>)} := S.enc_rec(<plain_rec_alert_noreneg>)
<plain_rec_alert_noreneg> ::= <ct_alert> <ver_12> <epoch1> <rec_seq1> b'\x00\x02' <al_warning> <ad_no_renegotiation> := S.dec_rec(<enc_rec_alert_noreneg>)


# ---- fragments that break RFC 6347 4.2.3 (C18): the fragments of a handshake message jointly contain the entire message, none reaches beyond it ----
# second ClientHello in two fragments: the second starts 8 bytes after the end of the first (a gap), or reaches 8 bytes beyond the end of the message; the spec makes no reaction mandatory (every reply, silence through the timer)
<ex_ch_cookie_frag_bad> ::= <TimerControl:tm_start> <Client:req_ch_cookie_f1_bad> (<Client:req_ch_cookie_f2_bad> <rsp_ch2_any> | <Server:rsp_hvr_frag1> <TimerControl:tm_cancel> <st_cookie> | <Server:rsp_alert_frag1> <TimerControl:tm_cancel> <st_closed>)  # [PFB-DTLS-T3] see README.md
<req_ch_cookie_f1_bad> ::= <req_ch_cookie_f1>
<req_ch_cookie_f2_bad> ::= <req_ch_cookie_f2_gap> | <req_ch_cookie_f2_over>
<req_ch_cookie_f2_gap> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <ch2_total_len> <ch2_mseq_f> <ch2_foff_2gap> <ch2_flen_2gap> <ch2_part_2gap>
where forall <r> in <req_ch_cookie_f2_gap>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch2_part_2gap>)), 2)
<req_ch_cookie_f2_over> ::= <ct_handshake> <ch2_recver> <epoch0> <rec_seq0_c2> <rec_len> <ht_client_hello> <ch2_total_len> <ch2_mseq_f> <ch2_foff_2> <ch2_flen_2over> <ch2_part_2over>
where forall <r> in <req_ch_cookie_f2_over>: <r>.<rec_len> == be(12 + len(bytes(<r>.<ch2_part_2over>)), 2)
<ch2_foff_2gap> ::= <byte>{3} := be(S.c2_off(2, -8), 3)
<ch2_flen_2gap> ::= <byte>{3} := be(len(S.c2_part(2, -8)), 3)
<ch2_part_2gap> ::= <byte>{n(<ch2_flen_2gap>)} := S.c2_part(2, -8)
<ch2_flen_2over> ::= <byte>{3} := be(len(S.c2_part_over()), 3)
<ch2_part_2over> ::= <byte>{n(<ch2_flen_2over>)} := S.c2_part_over()

# ---- CertificateURL (RFC 6066 5) in place of the Certificate after a CertificateRequest ----
# The extension is offered (<ext_cert_url>) and the server may echo it (<sh_ext_cert_url>); the message is sent whatever the server answered. The server's fetch of the URLs is an exchange with a third
# party, not modeled: its failure is a fatal certificate_unobtainable / bad_certificate_hash_value alert (RFC 6066 5) or silence; a server that does not support the extension rejects the message.
<ex_cert_url> ::= <TimerControl:tm_start> <Client:req_cert_url> <rsp_cert_url_reply>
# CertificateURL that breaks a mandatory requirement: a url that is not an absolute URI reference (RFC 6066 5), or URLAndHash.padding other than 0x01 (the spec makes no reaction mandatory: every reply)
<ex_cert_url_bad> ::= <TimerControl:tm_start> <Client:req_cert_url_bad> <rsp_cert_url_reply>
# RFC 6066 5: a server that requires the certificates sends the fatal certificate_unobtainable alert; otherwise it continues the handshake and MAY send a warning-level alert; silence = the handshake continues
<rsp_cert_url_reply> ::= <Server:rsp_alert_end> <TimerControl:tm_cancel> <st_closed> | <Server:rsp_alert_open_warning> <TimerControl:tm_cancel> <st_ecdhe_cr_cu> | <TimerEvent:tm_expired> <st_ecdhe_cr_cu>
<rsp_alert_open_warning> ::= <ct_alert> <rec_version> <epoch0> <seq48> b'\x00\x02' <al_warning> <alert_desc_open>
where forall <m> in <rsp_alert_open_warning>: chk('C111', <m>)
<alert_desc_open> ::= <ad_unexpected_message> | <ad_bad_record_mac> | <ad_record_overflow> | <ad_decompression_failure> | <ad_handshake_failure> | <ad_bad_certificate> | <ad_unsupported_certificate> | <ad_certificate_revoked> | <ad_certificate_expired> | <ad_certificate_unknown> | <ad_illegal_parameter> | <ad_unknown_ca> | <ad_access_denied> | <ad_decode_error> | <ad_decrypt_error> | <ad_protocol_version> | <ad_insufficient_security> | <ad_internal_error> | <ad_inappropriate_fallback> | <ad_user_canceled> | <ad_no_renegotiation> | <ad_unsupported_extension> | <ad_certificate_unobtainable> | <ad_unrecognized_name> | <ad_bad_certificate_status_response> | <ad_bad_certificate_hash_value> | <ad_unknown_psk_identity> | <ad_no_application_protocol>
<req_cert_url_bad> ::= <req_cert_url_rel> | <req_cert_url_badpad>
<ht_certificate_url> ::= b'\x15'
<req_cert_url> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_url> <hs_hdr_c> <cert_url_body>
<req_cert_url_rel> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_url> <hs_hdr_c> <cert_url_body_rel>
<req_cert_url_badpad> ::= <ct_handshake> <ver_12> <epoch0> <rec_seq0> <rec_len> <ht_certificate_url> <hs_hdr_c> <cert_url_body_badpad>
where forall <r> in <req_cert_url>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_url_body>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_url_body>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_url_body>)), 3)
where forall <r> in <req_cert_url_rel>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_url_body_rel>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_url_body_rel>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_url_body_rel>)), 3)
where forall <r> in <req_cert_url_badpad>: <r>.<rec_len> == be(12 + len(bytes(<r>.<cert_url_body_badpad>)), 2) and <r>.<hs_hdr_c>.<hs_len> == be(len(bytes(<r>.<cert_url_body_badpad>)), 3) and <r>.<hs_hdr_c>.<hs_flen> == be(len(bytes(<r>.<cert_url_body_badpad>)), 3)
# CertificateURL: CertChainType type; URLAndHash url_and_hash_list<1..2^16-1>; individual_certs: one URL per certificate, pkipath: a single URL
<cert_url_body> ::= <cert_url_individual> | <cert_url_pkipath>
<cert_url_individual> ::= <cct_individual> <uh_list_len> <url_and_hash>+
<cert_url_pkipath> ::= <cct_pkipath> <uh_list_len> <url_and_hash>
<cert_url_body_rel> ::= <cct_individual> <uh_list_len> <url_and_hash_rel>
<cert_url_body_badpad> ::= <cct_individual> <uh_list_len> <url_and_hash_badpad>
where forall <b> in <cert_url_individual>: <b>.<uh_list_len> == be(len(bytes(<b>)) - 3, 2)
where forall <b> in <cert_url_pkipath>: <b>.<uh_list_len> == be(len(bytes(<b>)) - 3, 2)
where forall <b> in <cert_url_body_rel>: <b>.<uh_list_len> == be(len(bytes(<b>)) - 3, 2)
where forall <b> in <cert_url_body_badpad>: <b>.<uh_list_len> == be(len(bytes(<b>)) - 3, 2)
<cct_individual> ::= b'\x00'
<cct_pkipath> ::= b'\x01'
<uh_list_len> ::= <byte>{2}
<url_and_hash> ::= <url_len> <url_abs> <uh_padding> <uh_sha1>
<url_and_hash_rel> ::= <url_len> <url_relative> <uh_padding> <uh_sha1>
<url_and_hash_badpad> ::= <url_len> <url_abs> <uh_padding_bad> <uh_sha1>
where forall <u> in <url_and_hash>: <u>.<url_len> == be(len(bytes(<u>.<url_abs>)), 2)
where forall <u> in <url_and_hash_rel>: <u>.<url_len> == be(len(bytes(<u>.<url_relative>)), 2)
where forall <u> in <url_and_hash_badpad>: <u>.<url_len> == be(len(bytes(<u>.<url_abs>)), 2)
<url_len> ::= <byte>{2}
<url_abs> ::= <url_http> | <url_https>
<url_http> ::= b'http://client.example/cert.der'
<url_https> ::= b'https://client.example/chain.pkipath'
<url_relative> ::= b'certs/client.der'
<uh_padding> ::= b'\x01'
<uh_padding_bad> ::= b'\x00' | r'[\x02-\x7f]'
<uh_sha1> ::= <byte>{20}

# =====================================================================================================
# Omissions (each names the spec section and the nearest nonterminal)
# =====================================================================================================
# TODO: RFC 5246 7.4.4 / 7.4.6 a renegotiation handshake of an ECDHE certificate suite with a CertificateRequest (the client Certificate and CertificateVerify of the rehandshake) is not sent, nearest <ex_reneg_full>: the key exchange of the PSK, ECDHE_PSK and ECDHE suites (<req_cke_re>, S.cke_fbody), ChangeCipherSpec and Finished on the new epoch are derived; a server that asks for a client certificate in the rehandshake gets none (the server's alert is accepted by <st_reneg_hs>).
# TODO: RFC 6347 4.2.8 / RFC 5077 3.4 the abbreviated handshake (<ex_reneg_resumed>: server ChangeCipherSpec and Finished first) is in the grammar, but none of the three tested servers answered a resuming or ticket ClientHello with one (Mbed TLS answers with a full handshake flight), so that path was not reached live; nearest <ex_reneg_resumed>.
# TODO: RFC 6066 5 client_certificate_url: the fetch of the certificates by the server is an exchange with a third party (an HTTP server named in the url); the CertificateURL message itself is sent, gated on the echoed <sh_ext_cert_url> (<flight_ecdhe_cr_cu>, <st_ecdhe_cr_cu>, <ex_cert_url>); nearest <ex_cert_url>.
# TODO: RFC 6347 4.2.4 retransmission: the client resends flight 3 (<ex_psk_ch_resend>, <ex_ecdhe_ch_resend>, <ex_ecdhe_psk_ch_resend>), flight 5 after the timer (<ex_flight5_retx>, <tm_start2>) and after flight 6 (<ex_flight5_resend>, MUST answer in FINISHED); not done: the retransmission of the first ClientHello with the same cookie in other states and of the server's flight 6 without the client's flight 5
# A request with a message_seq below next_receive_seq (RFC 6347 4.2.2, C17) is <req_cke_stale>; one ahead of next_receive_seq is <req_cke_psk_ahead> (<ex_psk_cke_ahead>).
# TODO: RFC 6347 4.2.3 several handshake messages in one server record and a fragmented HelloVerifyRequest, nearest <hs_rec_hdr_r>: a server record carries exactly one handshake message fragment; every message with a body (ServerHello, Certificate, CertificateStatus, ServerKeyExchange, CertificateRequest, NewSessionTicket) is accepted in fragments of any offset, in any order, duplicated or overlapping (<rsp_sh_*_frags>, <rsp_ske_frags>, <rsp_cert_frags>, <rsp_certstatus_frags>, <rsp_certreq_frags>, <rsp_nst_frags>); the empty ServerHelloDone cannot be fragmented; a HelloVerifyRequest is accepted whole only (S.observe_recv handles no fragmented one).
# TODO: RFC 5246 7.4.2 / 7.4.4 the contents of certificates (X.501 names, extensions beyond key type, key usage, basic constraints and the chain) are checked by S._cert only as far as the
#   chk() requirements need; nearest <rsp_cert>.
# TODO: RFC 8422 / RFC 4279 5.1 / RFC 5246 7.4.7.1 other key exchanges (RSA, DHE, DHE_PSK, RSA_PSK, ECDH fixed): forbidden by RFC 10015 or not implemented; nearest <cs_psk>.
# TODO: RFC 5764 4.2 SRTP key export and SRTP packets, nearest <ext_srtp>: another protocol (RFC 3711); only the use_srtp negotiation is sent (one profile list, empty MKI).
# TODO: Generic fallback for versions and extensions the manifest leaves out (DTLS 1.3, RFC 8449 record_size_limit, RFC 7919 FFDHE groups): unknown ServerHello extensions are
#   accepted by <sh_ext_other>; unknown handshake types are not accepted.
# Messages the server sends on its own initiative (RFC 6347 4.2.4 / 5246 7.4.1.1): <ex_unsol_hs_alert_*> (a warning alert, <rsp_alert_open_warning>) and <ex_unsol_hs_hr_*> (a plain HelloRequest, <rsp_hello_request_plain>) in every handshake state after the first ClientHello (<st_cookie>, <st_psk>, <st_ecdhe_psk>, <st_ecdhe>, <st_ecdhe_cr>, <st_ecdhe_cr_cu>); a retransmitted flight and unsolicited messages in <st_init> are not derived (todo below).
# TODO: RFC 6347 4.2.4 an unsolicited server message before the first ClientHello of the session (<st_init> as the start state): not accepted, nearest <st_init>. Before the first exchange a message is accepted only where a tested server sends it (none does), and Fandango would plan the server-first alternative at the very start; <st_init_after> (the state after a silent <tm_expired>) accepts them.
# TODO: RFC 6347 4.1.1 handshake flights of several records in one client datagram (two application_data records are sent by <ex_appdata_two>; ClientKeyExchange + ChangeCipherSpec + Finished as flight 5 is not), nearest <ex_psk_finish>: <req_cke_psk>, <req_ccs>, <req_fin> go out as three datagrams,
#   because the Finished of the third record depends on the keys and the transcript of the first record of the same message (the converter source would have to span all three).
# TODO: RFC 5246 7.4.1.3 / 6347 4.2.3 several handshake messages in one client record, fragmentation of client messages other than the second ClientHello and the ClientKeyExchange (<req_cke_f1>, <req_cke_f2>, <req_cke_g1>, <req_cke_g2>, <req_cke_g3>, <ex_cke_frag2>, <ex_cke_frag3>): not sent, nearest <hs_hdr_c>.
# TODO: RFC 6347 4.2.8 a new association that resumes the old session (a ClientHello with the session id of a closed association, abbreviated handshake ServerHello CCS Finished): not derived, nearest <ex_reneg>; the session id is offered only inside the renegotiation of the same association (<ch_body_re_resume>).
# TODO: RFC 5246 7.2.2 the level of a server alert in an encrypted record is opaque to the grammar unless <rsp_enc_alert_fatal> (`enc_alert_fatal`) asks for it.
# TODO: RFC 5246 7.4.1.4.1 unassigned hash / signature values (<sigalg_pair_c>); a CBC padding longer than the minimum is sent by <enc_rec_app_longpad> (S.enc_rec_longpad).
