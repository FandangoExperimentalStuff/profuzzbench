# tls.fan -- Transport Layer Security (TLS 1.2, RFC 5246 and TLS 1.3, RFC 9846) with the extensions of refs/spec/.
# Fandango plays the TLS client against a TLS server. Built from tools/gen_tls.py + tools/tls.tpl.
# Every rule names the spec section it follows.

# ======================================================================================================================
# TEST SETUP: everything the test setup decides is configured here, each value from an environment variable.
# ======================================================================================================================
import os, struct, random, hashlib

# Server names a request can address (SNI targets, RFC 6066 section 3); each session picks one of them.
TLS_SNI_HOSTS = [h for h in os.environ.get("TLS_SNI_HOSTS", "localhost").split(",") if h]
# Application protocols the servers can be asked for (RFC 7301 section 3.1); each session picks one of them.
TLS_ALPN_PROTOCOLS = [p for p in os.environ.get("TLS_ALPN_PROTOCOLS", "http/1.1,h2").split(",") if p]
# Pre-shared keys the servers are configured with (RFC 4279 5.1, 5.3): identity:key (hex) pairs, comma separated; the TLS 1.2 PSK and ECDHE_PSK suites use them.
# (the second one is an identity of 128 octets, the longest every implementation has to support (RFC 4279 5.3), with a key of 32 octets, the longest key of Mbed TLS)
TLS_PSK_LONG_IDENTITY = "long_identity_" + "x" * 114
TLS_PSK = os.environ.get("TLS_PSK", "Client_identity:1a2b3c4d," + TLS_PSK_LONG_IDENTITY + ":" + bytes((i * 7 + 3) & 255 for i in range(32)).hex())
PSK_DB = {i.encode(): bytes.fromhex(k) for i, k in (e.rsplit(":", 1) for e in TLS_PSK.split(",") if e)}
# Names of deviations that are tolerated (comma separated), see tolerated().
TOLERATED = os.environ.get("TOLERATED", "")
# Marker the party class delivers when the server closes the TCP connection (an event of the connection).
CLOSE_MARKER = b"[connection closed by server]"

def tolerated(name):
    return name in [t.strip() for t in TOLERATED.split(",")]

# ----------------------------------------------------------------------------------------------------------------------
# Helpers for lengths (RFC 5246 section 4.3 vectors; RFC 9846 section 3.4)
# ----------------------------------------------------------------------------------------------------------------------
def u8(n):
    return (n & 0xff).to_bytes(1, "big")
def split_hs_len(v):
    """The length of the whole handshake message that the ClientHello records of <client_hello_split_record> carry (RFC 9846 5.1: fragments of one message)."""
    try:
        root = v.parent.parent
        n = sum(len(bytes(x)) for x in root.find_subtrees("<chs_part1>")) + sum(len(bytes(x)) for x in root.find_subtrees("<chs_part2>"))
        return n.to_bytes(3, "big")
    except Exception:
        return b"\x00\x00\x00"
def split_cke_len(v):
    """The length of the whole ClientKeyExchange that the two records of <cke_ecdhe_split_record> carry (RFC 5246 6.2.1: a message may be fragmented across several records)."""
    try:
        root = v.parent.parent
        n = sum(len(bytes(x)) for x in root.find_subtrees("<cke_split_part1>")) + sum(len(bytes(x)) for x in root.find_subtrees("<cke_split_part2>"))
        return n.to_bytes(3, "big")
    except Exception:
        return b"\x00\x00\x00"
def split_cke_olen(v):
    """The length octet of the ECPoint of <cke_ecdhe_split_record> (it is in the first record, the point in the second)."""
    try:
        root = v.parent.parent.parent
        return len(b"".join(bytes(x) for x in root.find_subtrees("<cke_split_part2>"))).to_bytes(1, "big")
    except Exception:
        return b"\x00"
def u16(n):
    return (n & 0xffff).to_bytes(2, "big")
def u24(n):
    return (n & 0xffffff).to_bytes(3, "big")
def n_(x):
    return int.from_bytes(bytes(x), "big")

def pick_sni():
    return random.choice(TLS_SNI_HOSTS).encode()
def pick_alpn():
    return random.choice(TLS_ALPN_PROTOCOLS).encode()

_KEYS = {}
def gen_ec_share(group):
    """A fresh key share value of the group (RFC 9846 section 4.2.8.2); the private key is kept for the key schedule."""
    from cryptography.hazmat.primitives.asymmetric import ec, x25519, x448
    from cryptography.hazmat.primitives import serialization as s
    if group == 0x001d:
        k = x25519.X25519PrivateKey.generate()
        pub = k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    elif group == 0x001e:
        k = x448.X448PrivateKey.generate()
        pub = k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    else:
        curve = {0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[group]
        k = ec.generate_private_key(curve)
        pub = k.public_key().public_bytes(s.Encoding.X962, s.PublicFormat.UncompressedPoint)
    _KEYS[(group, pub)] = k
    return pub
def gen_share_x25519(): return gen_ec_share(0x001d)
def gen_share_x448(): return gen_ec_share(0x001e)
def gen_share_p256(): return gen_ec_share(0x0017)
_FIXED = []
def gen_share_p256_fixed():
    # the same share twice in one ClientHello: both entries have the same private key
    if not _FIXED:
        _FIXED.append(gen_ec_share(0x0017))
    return _FIXED[0]
def gen_share_p384(): return gen_ec_share(0x0018)
def gen_share_p521(): return gen_ec_share(0x0019)
def ffdhe_p_value():
    """Y = p of ffdhe2048 (RFC 9846 4.3.8.1: not below p - 1): the shared secret of a server that accepts it is 0^y = 0 (a known value)."""
    try:
        pub = FFDHE_P[0x0100].to_bytes(256, "big")
        _KEYS[(0x0100, pub)] = ("zero", len(pub))
        return pub
    except Exception:
        return b"\xff" * 256
_FFDHE_POOL = {}
def gen_share_ffdhe(group):
    """Y = g^x mod p of the ffdhe group (RFC 7919 appendix A, g = 2); x is kept for the key schedule.
    A pool of a few shares per group is built on demand and reused: Fandango calls a generator hundreds of times while it searches for a message
    and one 8192-bit modular exponentiation takes 50 ms (the search for a second ClientHello after a HelloRetryRequest to ffdhe8192 took 20-90 s)."""
    pool = _FFDHE_POOL.setdefault(group, [])
    if len(pool) >= 6:
        return random.choice(pool)
    p = FFDHE_P[group]
    x = random.getrandbits(256) | 1                  # a 256-bit exponent: private values need not be as large as p (RFC 7919 5.2)
    pub = pow(2, x, p).to_bytes((p.bit_length() + 7) // 8, "big")
    _KEYS[(group, pub)] = (p, x)
    pool.append(pub)
    return pub


def split_extra_parts(first):
    """Records still to come after the first part of a handshake message split over full-size records."""
    hs_len = int.from_bytes(bytes(list(first.find_subtrees("<hs_len_total>"))[0]), "big") + 4
    rec_len = int.from_bytes(bytes(list(first.find_subtrees("<rec_len_full>"))[0]), "big")
    return max(1, -(-hs_len // rec_len) - 1)

def rec_len_bounded(h):
    """RFC 9846 5.1: TLSPlaintext.length MUST NOT exceed 2^14 bytes (C144)."""
    return int.from_bytes(bytes(list(h.find_subtrees("<rec_len>"))[0]), "big") <= 16384

def rec_len_bounded_12(h):
    """RFC 5246 6.2.3: TLSCiphertext.length MUST NOT exceed 2^14 + 2048 bytes (C194); TLSCompressed 2^14 + 1024 (C193)."""
    return int.from_bytes(bytes(list(h.find_subtrees("<rec_len>"))[0]), "big") <= 16384 + 2048

def rec_len_bounded_13(h):
    """RFC 9846 5.2: TLSCiphertext.length MUST NOT exceed 2^14 + 256 bytes (C147)."""
    return int.from_bytes(bytes(list(h.find_subtrees("<rec_len>"))[0]), "big") <= 16384 + 256

def split_ok(s):
    first = s.children[0]
    want = int.from_bytes(bytes(list(first.find_subtrees("<hs_len_total>"))[0]), "big") + 4
    got = sum(int.from_bytes(bytes(list(p.find_subtrees("<rec_len>"))[0]), "big") for p in s.find_subtrees("<rec_hdr_hs>")) + int.from_bytes(bytes(list(first.find_subtrees("<rec_len_full>"))[0]), "big")
    return got == want

def ch1_part(name):
    """Bytes of the named part of the first ClientHello of the session (RFC 9846 4.1.2: the second ClientHello repeats it)."""
    return STATE.parts.get(name, b"")

def groups_unique(lst):
    b = bytes(lst)[2:]      # the groups of the list after its 16-bit length (the required groups of <ch_extensions_13> are <grp_...> symbols, the optional ones <named_group>)
    g = [b[i:i + 2] for i in range(0, len(b) - 1, 2)]
    return len(set(g)) == len(g)

def audit_ok(name, m=None):
    """True while no message of the server failed the named check of the layer beneath the grammar (tlsc.py: audit)."""
    return STATE.ok(name)

def client_der_ecdsa():
    return STATE.client_der()
def client_der_rsa():
    return STATE.client_der("rsa")
def client_der_badpair():
    return STATE.client_der("badpair")
def client_der_badtype():
    return STATE.client_der("badtype")
def client_sig_13():
    return STATE.client_sig13()
def client_sig_13_bad():
    return STATE.client_sig13(True)
def client_sig_12():
    return STATE.client_sig12()
def client_sig_12_bad():
    return STATE.client_sig12("bad")
def client_sig_12_sha1():
    return STATE.client_sig12("sha1")
def client_sig_12_rsa():
    return STATE.client_sig12("rsa")

def mfl_negotiated(x=None):
    try:
        return bool(getattr(STATE, "mfl", None))
    except Exception:
        return False

def cr12_ok(x=None):
    """RFC 5246 7.4.6, 7.4.8 (C229, C230, C232, C233): the client's certificate is sent only after a CertificateRequest that lists the certificate type ecdsa_sign and the pair ecdsa_secp256r1_sha256."""
    try:
        return bool(STATE.cr12_allows())
    except Exception:
        return False
def cr13_ok(x=None):
    """RFC 9846 4.4.3 (C116): the client's certificate is sent only after a CertificateRequest whose signature_algorithms lists ecdsa_secp256r1_sha256."""
    try:
        return bool(STATE.cr13_allows())
    except Exception:
        return False
def scheme12_unlisted(x=None):
    """RFC 5246 7.4.8: a scheme label that the CertificateRequest of the connection does not list (the label of a CertificateVerify that breaks the rule)."""
    try:
        v = int.from_bytes(bytes(x), "big")
        return v not in ((getattr(STATE, "cr12", None) or ([], []))[1])
    except Exception:
        return False
def scheme13_unlisted(x=None):
    """RFC 9846 4.4.3: a scheme label that the CertificateRequest does not list."""
    try:
        v = int.from_bytes(bytes(x), "big")
        return v not in (getattr(STATE, "cr13_sa", None) or [])
    except Exception:
        return False

def pha_ctx_raw():
    return STATE.pha_ctx_raw()

def pha_context():
    return STATE.pha_context()

def hrr_cookie():
    return STATE.cookie if STATE.cookie else b"\x00"

def hrr_other_group_bytes():
    """A group other than the one the HelloRetryRequest selected (RFC 9846 4.1.2: the second ClientHello's key_share must be for the selected group)."""
    return b"\x00\x17" if hrr_group_bytes() == b"\x00\x1d" else b"\x00\x1d"

def gen_share_other_group():
    """A real key share of the group that is not the one the HelloRetryRequest selected."""
    return gen_ec_share(int.from_bytes(hrr_other_group_bytes(), "big"))

def hrr_group_bytes():
    return STATE.hrr_group if STATE.hrr_group is not None else b"\x00\x1d"

def gen_share_hrr():
    """A key share of the group the HelloRetryRequest selected (RFC 9846 4.1.2)."""
    g = int.from_bytes(hrr_group_bytes(), "big")
    if g in (0x0017, 0x0018, 0x0019, 0x001d, 0x001e):
        return gen_ec_share(g)
    if g in FFDHE_P:
        return gen_share_ffdhe(g)
    return os.urandom(32)

# ----------------------------------------------------------------------------------------------------------------------
# The layer beneath the grammar: record protection and the key schedule (RFC 9846 5.2, 7; RFC 5246 6.2.3, 6.3, 8).
# It only observes the bytes sent and received; the grammar derives every message.
# ----------------------------------------------------------------------------------------------------------------------
FFDHE_P = {
    0x0100: int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF', 16),
    0x0101: int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF', 16),
    0x0102: int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E655F6AFFFFFFFFFFFFFFFF', 16),
    0x0103: int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538CD72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CD0E40E65FFFFFFFFFFFFFFFF', 16),
    0x0104: int('FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538CD72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C8381E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF86B63142A3AB8829555B2F747C932665CB2C0F1CC01BD70229388839D2AF05E454504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC99E9E31650C1217B624816CDAD9A95F9D5B8019488D9C0A0A1FE3075A577E23183F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D0822E506A9F4614E011E2A94838FF88CD68C8BB7C5C6424CFFFFFFFFFFFFFFFF', 16),
}
# TLS record protection and key schedule, the "layer beneath the grammar": it only observes the messages the grammar
# sends and receives and derives the keys of RFC 9846 section 7 / RFC 5246 section 6.3 and 8 from them.
import hashlib, hmac, os, struct, threading
from cryptography.hazmat.primitives.asymmetric import ec, x25519, x448
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, ChaCha20Poly1305

# cipher suite -> (aead name, key length, hash name, tag length)       RFC 9846 appendix B.4
SUITES13 = {
    0x1301: ("aesgcm", 16, "sha256", 16), 0x1302: ("aesgcm", 32, "sha384", 16), 0x1303: ("chacha", 32, "sha256", 16),
    0x1304: ("aesccm", 16, "sha256", 16), 0x1305: ("aesccm", 16, "sha256", 8),
}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

def _aead(kind, key, tag):
    if kind == "aesgcm":
        return AESGCM(key)
    if kind == "chacha":
        return ChaCha20Poly1305(key)
    return AESCCM(key, tag_length=tag)

def hkdf_extract(h, salt, ikm):
    return hmac.new(salt if salt else bytes(hashlib.new(h).digest_size), ikm, h).digest()

def hkdf_expand(h, prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:length]

def expand_label(h, secret, label, context, length):
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(h, secret, info, length)

def split_records(buf):
    """Splits a byte stream into complete records (type, version, fragment); returns them and the rest."""
    recs = []
    while len(buf) >= 5:
        n = struct.unpack(">H", buf[3:5])[0]
        if len(buf) < 5 + n:
            break
        recs.append((buf[0], buf[1:3], buf[5:5 + n]))
        buf = buf[5 + n:]
    return recs, buf

def split_hs(buf):
    msgs = []
    while len(buf) >= 4:
        n = int.from_bytes(buf[1:4], "big")
        if len(buf) < 4 + n:
            break
        msgs.append(buf[:4 + n])
        buf = buf[4 + n:]
    return msgs, buf


def _log(msg):
    pass


class Dir:
    """Protection of one direction of the connection."""
    def __init__(self):
        self.key = None
        self.iv = None
        self.seq = 0
        self.kind = None
        self.tag = 16
        self.secret = None

    def set(self, kind, key, iv, tag, secret=None):
        self.kind, self.key, self.iv, self.tag, self.seq, self.secret = kind, key, iv, tag, 0, secret

    @property
    def active(self):
        return self.key is not None

    def nonce(self):
        return bytes(a ^ b for a, b in zip(self.iv, (b"\x00" * 4) + struct.pack(">Q", self.seq)))

    def seal(self, plaintext, seq=None):
        n = len(plaintext) + self.tag
        aad = b"\x17\x03\x03" + struct.pack(">H", n)
        return _aead(self.kind, self.key, self.tag).encrypt(self.nonce(), plaintext, aad)

    def open(self, fragment):
        aad = b"\x17\x03\x03" + struct.pack(">H", len(fragment))
        return _aead(self.kind, self.key, self.tag).decrypt(self.nonce(), fragment, aad)



# TLS 1.2 AEAD cipher suites (RFC 5288, RFC 5289, RFC 7905): suite -> (aead, key length, hash of the PRF, key exchange)
SUITES12 = {
    0xc02b: ("aesgcm", 16, "sha256", "ecdhe"), 0xc02c: ("aesgcm", 32, "sha384", "ecdhe"),
    0xc02f: ("aesgcm", 16, "sha256", "ecdhe"), 0xc030: ("aesgcm", 32, "sha384", "ecdhe"),
    0xcca8: ("chacha", 32, "sha256", "ecdhe"), 0xcca9: ("chacha", 32, "sha256", "ecdhe"),
    0x009e: ("aesgcm", 16, "sha256", "dhe"), 0x009f: ("aesgcm", 32, "sha384", "dhe"), 0xccaa: ("chacha", 32, "sha256", "dhe"),
    0x009c: ("aesgcm", 16, "sha256", "rsa"), 0x009d: ("aesgcm", 32, "sha384", "rsa"),
    # RFC 7251: AES-CCM (16 / 8 octet tag), PRF SHA-256
    0xc0ac: ("aesccm", 16, "sha256", "ecdhe"), 0xc0ad: ("aesccm", 32, "sha256", "ecdhe"),
    0xc0ae: ("aesccm8", 16, "sha256", "ecdhe"), 0xc0af: ("aesccm8", 32, "sha256", "ecdhe"),
    # RFC 5289 / RFC 4492: AES-CBC with HMAC (MAC-then-encrypt, or encrypt-then-MAC when RFC 7366 was negotiated)
    0xc009: ("cbc", 16, "sha256", "ecdhe"), 0xc00a: ("cbc", 32, "sha256", "ecdhe"),
    0xc013: ("cbc", 16, "sha256", "ecdhe"), 0xc014: ("cbc", 32, "sha256", "ecdhe"),
    0xc023: ("cbc", 16, "sha256", "ecdhe"), 0xc024: ("cbc", 32, "sha384", "ecdhe"),
    0xc027: ("cbc", 16, "sha256", "ecdhe"), 0xc028: ("cbc", 32, "sha384", "ecdhe"),
    # RFC 6655: AES-CCM with RSA / DHE_RSA; RFC 5246 A.5: AES-CBC with RSA / DHE_RSA (HMAC SHA-1 / SHA-256)
    0xc09c: ("aesccm", 16, "sha256", "rsa"), 0xc09d: ("aesccm", 32, "sha256", "rsa"), 0xc09e: ("aesccm", 16, "sha256", "dhe"), 0xc09f: ("aesccm", 32, "sha256", "dhe"),
    0x002f: ("cbc", 16, "sha256", "rsa"), 0x0035: ("cbc", 32, "sha256", "rsa"), 0x003c: ("cbc", 16, "sha256", "rsa"), 0x003d: ("cbc", 32, "sha256", "rsa"),
    0x0033: ("cbc", 16, "sha256", "dhe"), 0x0039: ("cbc", 32, "sha256", "dhe"), 0x0067: ("cbc", 16, "sha256", "dhe"), 0x006b: ("cbc", 32, "sha256", "dhe"),
    # RFC 4279, 5487, 6655, 7905: PSK suites (key exchange "psk": no certificate, pre-master secret from the shared key)
    0x008c: ("cbc", 16, "sha256", "psk"), 0x008d: ("cbc", 32, "sha256", "psk"), 0x00ae: ("cbc", 16, "sha256", "psk"), 0x00af: ("cbc", 32, "sha384", "psk"),
    0x00a8: ("aesgcm", 16, "sha256", "psk"), 0x00a9: ("aesgcm", 32, "sha384", "psk"), 0xccab: ("chacha", 32, "sha256", "psk"),
    0xc0a4: ("aesccm", 16, "sha256", "psk"), 0xc0a5: ("aesccm", 32, "sha256", "psk"), 0xc0a8: ("aesccm8", 16, "sha256", "psk"), 0xc0a9: ("aesccm8", 32, "sha256", "psk"),
    # RFC 5489, 7905, 8442: ECDHE_PSK suites (no certificate; ephemeral ECDH mixed with the shared key)
    0xc035: ("cbc", 16, "sha256", "ecdhe_psk"), 0xc036: ("cbc", 32, "sha256", "ecdhe_psk"), 0xc037: ("cbc", 16, "sha256", "ecdhe_psk"), 0xc038: ("cbc", 32, "sha384", "ecdhe_psk"),
    0xccac: ("chacha", 32, "sha256", "ecdhe_psk"), 0xd001: ("aesgcm", 16, "sha256", "ecdhe_psk"), 0xd002: ("aesgcm", 32, "sha384", "ecdhe_psk"),
    0xd003: ("aesccm8", 16, "sha256", "ecdhe_psk"), 0xd005: ("aesccm", 16, "sha256", "ecdhe_psk"),
    # RFC 8422 / RFC 4492 2.1, RFC 5289 (F126): static ECDH (ECDH_ECDSA and ECDH_RSA; the server's certificate holds the ECDH key): the pre-master secret is the ECDH of the client's ephemeral key
    # and the key of the server certificate (kx "ecdh"); no ServerKeyExchange
    0xc004: ("cbc", 16, "sha256", "ecdh"), 0xc005: ("cbc", 32, "sha256", "ecdh"), 0xc00e: ("cbc", 16, "sha256", "ecdh"), 0xc00f: ("cbc", 32, "sha256", "ecdh"),
    0xc025: ("cbc", 16, "sha256", "ecdh"), 0xc026: ("cbc", 32, "sha384", "ecdh"), 0xc029: ("cbc", 16, "sha256", "ecdh"), 0xc02a: ("cbc", 32, "sha384", "ecdh"),
    0xc02d: ("aesgcm", 16, "sha256", "ecdh"), 0xc02e: ("aesgcm", 32, "sha384", "ecdh"), 0xc031: ("aesgcm", 16, "sha256", "ecdh"), 0xc032: ("aesgcm", 32, "sha384", "ecdh"),
}
CBC_MAC = {0x002f: ("sha1", 20), 0x0035: ("sha1", 20), 0x003c: ("sha256", 32), 0x003d: ("sha256", 32),
           0x0033: ("sha1", 20), 0x0039: ("sha1", 20), 0x0067: ("sha256", 32), 0x006b: ("sha256", 32),
           0x008c: ("sha1", 20), 0x008d: ("sha1", 20), 0x00ae: ("sha256", 32), 0x00af: ("sha384", 48),
           0xc035: ("sha1", 20), 0xc036: ("sha1", 20), 0xc037: ("sha256", 32), 0xc038: ("sha384", 48),
           0xc009: ("sha1", 20), 0xc00a: ("sha1", 20), 0xc013: ("sha1", 20), 0xc014: ("sha1", 20),
           0xc023: ("sha256", 32), 0xc024: ("sha384", 48), 0xc027: ("sha256", 32), 0xc028: ("sha384", 48),
           0xc004: ("sha1", 20), 0xc005: ("sha1", 20), 0xc00e: ("sha1", 20), 0xc00f: ("sha1", 20),
           0xc025: ("sha256", 32), 0xc026: ("sha384", 48), 0xc029: ("sha256", 32), 0xc02a: ("sha384", 48)}

def prf12(h, secret, label, seed, n):
    """The TLS 1.2 PRF (RFC 5246 5): P_hash(secret, label + seed)."""
    seed = label + seed
    a, out = seed, b""
    while len(out) < n:
        a = hmac.new(secret, a, h).digest()
        out += hmac.new(secret, a + seed, h).digest()
    return out[:n]


class Dir12:
    """Protection of one direction of a TLS 1.2 connection (RFC 5246 6.2.3, RFC 7905, RFC 7251, RFC 7366)."""
    def __init__(self, kind, key, iv, mac=None, etm=False):
        self.kind, self.key, self.iv, self.seq = kind, key, iv, 0
        self.mac, self.etm = mac, etm

    def _mac(self, seq, ct, data):
        h, k = self.mac
        return hmac.new(k, seq + bytes([ct]) + b"\x03\x03" + struct.pack(">H", len(data)) + data, h).digest()

    def seal(self, ct, plaintext, mode=None):
        """mode: None = a correct record; "badpad" = a CBC record whose padding bytes are not all equal to padding_length (RFC 5246 6.2.3.2, C195), "badlen" = a CBC fragment that is not a multiple of the block size
        (C196); for an AEAD record both modes damage the authentication tag (RFC 5246 6.2.3.3)."""
        r = self._seal(ct, plaintext, mode)
        if mode and self.kind != "cbc":
            r = r[:-1] + bytes([r[-1] ^ 1])
        return r

    def _seal(self, ct, plaintext, mode):
        seq = struct.pack(">Q", self.seq)
        if self.kind == "cbc":
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            iv = os.urandom(16)
            mac_p = self._mac(seq, ct, plaintext)
            if mode == "badmac" and not self.etm:
                mac_p = mac_p[:-1] + bytes([mac_p[-1] ^ 1])      # RFC 5246 6.2.3.2: MAC-then-encrypt, the MAC inside the plaintext is wrong
            data = plaintext if self.etm else plaintext + mac_p
            n = 16 - (len(data) % 16)
            if mode == "badpad" and n == 1:
                n = 17
            pad = bytearray([n - 1]) * n
            if mode == "badpad":
                pad[0] ^= 1
            data += bytes(pad)
            enc = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()
            c = iv + enc.update(data) + enc.finalize()
            if self.etm:
                m = self._mac(seq, ct, c)
                if mode == "badmac":
                    m = m[:-1] + bytes([m[-1] ^ 1])          # RFC 7366 3: encrypt-then-MAC, the appended MAC is wrong
                r = c + m
            else:
                r = c
            return r + b"\x00" if mode == "badlen" else r
        aad = seq + bytes([ct]) + b"\x03\x03" + struct.pack(">H", len(plaintext))
        if self.kind == "aesgcm":
            return seq + AESGCM(self.key).encrypt(self.iv + seq, plaintext, aad)
        if self.kind in ("aesccm", "aesccm8"):
            return seq + AESCCM(self.key, tag_length=16 if self.kind == "aesccm" else 8).encrypt(self.iv + seq, plaintext, aad)
        nonce = bytes(a ^ b for a, b in zip(self.iv, b"\x00" * 4 + seq))
        return ChaCha20Poly1305(self.key).encrypt(nonce, plaintext, aad)

    def open(self, ct, frag):
        seq = struct.pack(">Q", self.seq)
        if self.kind == "cbc":
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            ml = hashlib.new(self.mac[0]).digest_size
            if self.etm:
                body, tag = frag[:-ml], frag[-ml:]
                if not hmac.compare_digest(self._mac(seq, ct, body), tag):
                    raise ValueError("bad MAC")
                iv, c = body[:16], body[16:]
            else:
                iv, c = frag[:16], frag[16:]
            dec = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor()
            data = dec.update(c) + dec.finalize()
            n = data[-1] + 1
            if n > len(data) or data[-n:] != bytes([n - 1]) * n:
                raise ValueError("bad padding")
            data = data[:-n]
            if self.etm:
                return data
            pt, tag = data[:-ml], data[-ml:]
            if not hmac.compare_digest(self._mac(seq, ct, pt), tag):
                raise ValueError("bad MAC")
            return pt
        if self.kind in ("aesgcm", "aesccm", "aesccm8"):
            tl = 16 if self.kind != "aesccm8" else 8
            explicit, body = frag[:8], frag[8:]
            aad = seq + bytes([ct]) + b"\x03\x03" + struct.pack(">H", len(body) - tl)
            if self.kind == "aesgcm":
                return AESGCM(self.key).decrypt(self.iv + explicit, body, aad)
            return AESCCM(self.key, tag_length=tl).decrypt(self.iv + explicit, body, aad)
        aad = seq + bytes([ct]) + b"\x03\x03" + struct.pack(">H", len(frag) - 16)
        nonce = bytes(a ^ b for a, b in zip(self.iv, b"\x00" * 4 + seq))
        return ChaCha20Poly1305(self.key).decrypt(nonce, frag, aad)


_CLIENT_CRED = []

def client_credentials():
    """The client's key and self-signed certificate (ECDSA P-256), made once: no server under test trusts it, but they accept an untrusted client certificate (GnuTLS requests, Mbed TLS auth_mode=optional)."""
    if not _CLIENT_CRED:
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls-fan client")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=60)).sign(key, hashes.SHA256()))
        _CLIENT_CRED.append((key, cert.public_bytes(serialization.Encoding.DER)))
    return _CLIENT_CRED[0]


def _u24(n):
    return struct.pack(">I", n)[1:]


_ALT_CERTS = {}

def _self_signed(key, hash_alg, cn="tls-fan client"):
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import serialization
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=60)).sign(key, hash_alg))
    return cert.public_bytes(serialization.Encoding.DER)


def rsa_credentials():
    """An RSA key and a self-signed certificate of it (a client certificate whose key is not ECDSA/EdDSA, RFC 8422 3.1 / 5.6, C321, C329)."""
    if "rsa_key" not in _ALT_CERTS:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(65537, 2048)
        _ALT_CERTS["rsa_key"] = key
        _ALT_CERTS["rsa_cert"] = _self_signed(key, hashes.SHA256())
    return _ALT_CERTS["rsa_key"], _ALT_CERTS["rsa_cert"]


def cert_badpair(listed):
    """RFC 5246 7.4.6 (C229, C233): a self-signed certificate signed with a hash/signature pair that supported_signature_algorithms does not list
    (the first of ECDSA SHA-224, ECDSA SHA-512, ECDSA SHA-384, Ed25519, Ed448, RSA PKCS#1 SHA-256 that is not listed; SHA-1 certificates cannot be made by the crypto library)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ed448
    cands = [(0x0303, "ec", hashes.SHA224), (0x0603, "ec", hashes.SHA512), (0x0503, "ec", hashes.SHA384), (0x0807, "ed25519", None),
             (0x0808, "ed448", None), (0x0401, "rsa", hashes.SHA256)]
    pick = next((c for c in cands if c[0] not in listed), cands[0])
    if pick[0] not in _ALT_CERTS:
        if pick[1] == "ec":
            key = client_credentials()[0]
        elif pick[1] == "ed25519":
            key = ed25519.Ed25519PrivateKey.generate()
        elif pick[1] == "ed448":
            key = ed448.Ed448PrivateKey.generate()
        else:
            key = rsa_credentials()[0]
        _ALT_CERTS[pick[0]] = _self_signed(key, pick[2]() if pick[2] else None)
    return _ALT_CERTS[pick[0]]


def cert_badtype(types):
    """RFC 5246 7.4.6 (C230, C232): a certificate whose key type certificate_types does not cover for any list a server can send: an X25519 key
    (a Diffie-Hellman key: no ClientCertificateType of RFC 5246 7.4.4 or RFC 8422 5.5 names it, and it is neither RSA, DSA, ECDSA nor EdDSA), signed by an Ed25519 key."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import serialization
    if "x25519t" not in _ALT_CERTS:
        signer = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dh-key")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(x25519.X25519PrivateKey.generate().public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=60)).sign(signer, None))
        _ALT_CERTS["x25519t"] = cert.public_bytes(serialization.Encoding.DER)
    return _ALT_CERTS["x25519t"]


def other_scheme(listed):
    """A SignatureScheme that the CertificateRequest does not list (RFC 9846 4.4.3, RFC 5246 7.4.8): the label of a CertificateVerify that breaks the rule."""
    for c in (0x0807, 0x0808, 0x0809, 0x0804, 0x0805, 0x0806, 0x0603, 0x0503, 0x0203, 0x0201, 0x0401, 0x0501, 0x0601):
        if c not in listed:
            return c
    return 0x0403


def _without_early_data(block):
    """An extension block (a sequence of extensions) without the early_data extension (type 42)."""
    out, p = b"", 0
    while p + 4 <= len(block):
        et, el = struct.unpack(">HH", block[p:p + 4])
        if et != 42:
            out += block[p:p + 4 + el]
        p += 4 + el
    return out + block[p:] if p < len(block) else out


class T13:
    """What the layer beneath the grammar knows of a TLS 1.3 connection (RFC 9846)."""
    def __init__(self, keys):
        self.keys = keys                      # (group, public value) -> private key of the key shares the grammar generated
        self.keymap = {}                      # group -> private key of the key share the ClientHello carried
        self.parts = {}                       # parts of the first ClientHello the second one repeats (RFC 9846 4.1.2)
        self.hrr_group = None
        self.bad_share_groups = set()
        self.lock = threading.RLock()
        self.version = None                   # 13 once a TLS 1.3 ServerHello was seen
        self.rbuf = b""
        self.sbuf = b""
        self.hsbuf = {"c": b"", "s": b""}
        self.transcript = b""
        self.ch1 = None
        self.suite = None
        self.hash = "sha256"
        self.rd = Dir()                       # server -> client protection
        self.client_vd = b""                  # TLS 1.2: verify_data of the first Finished messages
        self.server_vd = b""
        self.fin12_done = False
        self.wr = Dir()                       # client -> server protection
        self.plain = {}                       # ciphertext fragment -> TLSInnerPlaintext (what the converter reads)
        self.hs_secret = None
        self.c_hs = self.s_hs = None
        self.master = None
        self.c_ap = self.s_ap = None
        self.exporter = None
        self.resumption = None
        self.server_finished_seen = False
        self.client_finished_sent = False
        self.pha = False                      # a post-handshake CertificateRequest awaits its response (RFC 9846 4.6.2)
        self.pha_ctx = b""
        self.pha_tr = b""
        self.pha_seen = 0
        self.events = []
        self.session_tickets = []
        # TLS 1.2
        self.crandom = self.srandom = None
        self.suite12 = None
        self.ems = False
        self.etm = False
        self.server_cert = None
        self.ske = None
        self.master = None
        self.keyblock = None
        self.rd12 = self.wr12 = None          # active protection (after the ChangeCipherSpec of that direction)
        self.pend_rd = self.pend_wr = None
        self.pms_by_epms = {}
        self.problems = []                    # audit: names of the checks the server's messages failed
        self.ch1info = self.chlast = None     # the ClientHellos sent (parsed)
        self.hrr_suite = None
        self.cookie = None
        self.sh12info = None
        self.sec_first = None                 # RFC 5746 3.4: did the first ServerHello carry renegotiation_info (secure_renegotiation flag TRUE)?
        self.reneg = None                     # "good" / "bad": kind of the renegotiation ClientHello sent last
        self.downgrade = False
        self.leaf = None
        self.leaf_kind = None
        self.cv_ctx = None
        self.ticket_ages = []
        self.ticket_nonces = []

    # --- hashes
    def th(self, data=None):
        return hashlib.new(self.hash, self.transcript if data is None else data).digest()

    def hlen(self):
        return hashlib.new(self.hash).digest_size

    # --- handshake messages seen (both directions, in order)
    def hs_message(self, who, msg):
        t = msg[0]
        self.audit(who, msg)
        if self.server_finished_seen and who == "s":
            # post-handshake messages are not part of the handshake transcript (RFC 9846 4.4.1, 4.6)
            if t == 4:
                self.session_tickets.append(msg)
            if t == 13 and self.version == 13 and self.client_finished_sent:
                # post-handshake authentication (RFC 9846 4.6.2): the context is the client's history + client Finished + CertificateRequest
                self.pha = True
                self.pha_seen += 1
                self.pha_ctx = bytes(msg[5:5 + msg[4]])
                self.pha_tr = self.transcript + msg
            return
        if self.client_finished_sent and who == "c":
            if self.pha and t in (11, 15, 20):
                self.pha_tr += msg
                if t == 20:
                    self.pha = False
            return
        if self.version == 12 or (who == "s" and t == 2 and self.is_12_hello(msg)):
            self.hs_message_12(who, msg)
            return
        if who == "c" and t == 1:
            if self.ch1 is None:
                self.ch1 = msg
                self.read_parts(msg)
            self.transcript += msg
            self.crandom = msg[6:38]
            self.read_key_shares(msg)
            return
        if who == "s" and t == 2:
            body = msg[4:]
            rnd = body[2:34]
            sid_len = body[34]
            off = 35 + sid_len
            suite = struct.unpack(">H", body[off:off + 2])[0]
            if suite in SUITES13:
                self.suite = suite
                self.hash = SUITES13[suite][2]
            exts = {}
            e = body[off + 3:]
            if len(e) >= 2:
                n = struct.unpack(">H", e[:2])[0]
                p = e[2:2 + n]
                while len(p) >= 4:
                    et, el = struct.unpack(">HH", p[:4])
                    exts[et] = p[4:4 + el]
                    p = p[4 + el:]
            if exts.get(43) == b"\x03\x04":
                if getattr(self, "ccs13_first", None) is None:
                    self.ccs13_first = "pending"      # RFC 9846 D.4 (C181): the change_cipher_spec follows this first handshake message of the server directly
                if rnd == HRR_RANDOM:
                    self.hrr_pending_ccs = True
                    if 51 in exts:
                        self.hrr_group = exts[51][:2]
                    if 44 in exts:
                        self.cookie = exts[44][2:]
                    # RFC 9846 4.4.1: the first ClientHello is replaced by a synthetic message_hash message
                    h = hashlib.new(self.hash, self.ch1).digest()
                    self.transcript = b"\xfe\x00\x00" + bytes([len(h)]) + h + msg
                    self.ch2_pending = True
                    return
                self.version = 13
                self.transcript += msg
                if 51 in exts:
                    self.derive_handshake(struct.unpack(">H", exts[51][:2])[0], exts[51][4:])
            else:
                self.transcript += msg
            return
        self.transcript += msg
        if who == "s" and t == 20 and self.rd.active and not self.server_finished_seen and self.version == 13:
            self.server_finished_seen = True
            self.derive_application()
        if who == "c" and t == 20 and self.version == 13:
            self.client_finished_sent = True

    def is_12_hello(self, sh):
        body = sh[4:]
        off = 35 + body[34]
        e = body[off + 3:]
        if len(e) >= 2:
            p = e[2:2 + struct.unpack(">H", e[:2])[0]]
            while len(p) >= 4:
                et, el = struct.unpack(">HH", p[:4])
                if et == 43:
                    return False
                p = p[4 + el:]
        return True

    def hs_message_12(self, who, msg):
        t = msg[0]
        if who == "s" and t == 0:
            return    # RFC 5246 7.4.1.1: a HelloRequest is not part of the handshake hashes
        if who == "c" and t == 1 and self.version is None:
            self.crandom = msg[6:38]
            self.transcript += msg
            self.read_key_shares(msg)
            return
        if who == "c" and t == 1 and self.version is not None:
            # RFC 5246 7.3: a renegotiation ClientHello starts a new full handshake inside the connection: a new transcript, new randoms, new keys (RFC 5746 3.5)
            self.crandom = msg[6:38]
            self.srandom = None
            self.transcript = bytes(msg)
            self.ems = self.etm = False
            self.ske = None
            self.server_cert = None
            self.master_prev = self.master or getattr(self, "master_prev", None)      # the master secret of the session: an abbreviated handshake (resumption by session id) reuses it
            self.master = None
            self.pend_rd = self.pend_wr = None
            self.reneg_active = True
            self.reneg_fin = set()
            self.abbrev = False
            return
        self.transcript += msg
        body = msg[4:]
        if who == "s" and t == 2:
            self.version = 12
            self.srandom = body[2:34]
            off = 35 + body[34]
            self.suite12 = struct.unpack(">H", body[off:off + 2])[0]
            try:
                _dbg("ServerHello suite12 %04x" % self.suite12)
            except NameError:
                pass
            e = body[off + 3:]
            if len(e) >= 2:
                p = e[2:2 + struct.unpack(">H", e[:2])[0]]
                while len(p) >= 4:
                    et, el = struct.unpack(">HH", p[:4])
                    if et == 23:
                        self.ems = True
                    if et == 22:
                        self.etm = True
                    p = p[4 + el:]
            if self.suite12 in SUITES12:
                self.hash = SUITES12[self.suite12][2]
            ci_ = self.chlast
            if getattr(self, "reneg_active", False) and ci_ is not None and ci_.get("sid") and bytes(body[35:35 + body[34]]) == bytes(ci_["sid"]) and getattr(self, "master_prev", None) and self.suite12 in SUITES12:
                # RFC 5246 7.3: the server echoes the session id of the ClientHello: an abbreviated handshake, the master secret of the session is used with the new randoms
                self.abbrev = True
                self.master = self.master_prev
                self.derive_keys12()
        elif who == "s" and t == 11:
            try:
                n = int.from_bytes(body[3:6], "big")
                self.server_cert = body[6:6 + n]
            except Exception:
                pass
        elif who == "s" and t == 12:
            kx_ = SUITES12.get(self.suite12, (0, 0, 0, ""))[3]
            if kx_ in ("psk", "ecdhe_psk"):
                # RFC 4279 2: psk_identity_hint<0..2^16-1>; RFC 5489 2: the hint, then the ECParameters and the ECPoint (no signature)
                try:
                    q = 2 + int.from_bytes(body[0:2], "big")
                    self.psk_hint = bytes(body[2:q])
                    if kx_ == "ecdhe_psk" and body[q] == 3:
                        self.ske = ("ecdhe", struct.unpack(">H", body[q + 1:q + 3])[0], bytes(body[q + 4:q + 4 + body[q + 3]]))
                    else:
                        self.ske = None
                except Exception:
                    self.ske = None
            elif body[0] == 3:
                self.ske = ("ecdhe", struct.unpack(">H", body[1:3])[0], bytes(body[4:4 + body[3]]))
            else:
                try:
                    pl = int.from_bytes(body[0:2], "big"); p = int.from_bytes(body[2:2 + pl], "big"); q = 2 + pl
                    gl = int.from_bytes(body[q:q + 2], "big"); g = int.from_bytes(body[q + 2:q + 2 + gl], "big"); q += 2 + gl
                    yl = int.from_bytes(body[q:q + 2], "big"); y = int.from_bytes(body[q + 2:q + 2 + yl], "big")
                    self.ske = ("dhe", p, g, y)
                except Exception:
                    self.ske = None
        elif who == "c" and t == 16:
            self.on_cke(msg)
        elif t == 20 and (not self.fin12_done or getattr(self, "reneg_active", False)):
            # the verify_data of the latest handshake (RFC 5746 3.5: renegotiation_info of a renegotiation ClientHello)
            if who == "c":
                self.client_vd = bytes(body)
            else:
                self.server_vd = bytes(body)
                self.fin12_done = True
            if getattr(self, "reneg_active", False):
                self.reneg_fin.add(who)
                if len(self.reneg_fin) == 2:
                    self.reneg_active = False      # both Finished messages were seen: the renegotiation handshake is complete
                    self.reneg = None
                    self.reneg_done = getattr(self, "reneg_done", 0) + 1

    def on_cke(self, msg):
        """The ClientKeyExchange was sent: pre-master secret, master secret and key block (RFC 5246 8.1, 6.3; RFC 7627)."""
        body = msg[4:]
        suite = SUITES12.get(self.suite12)
        if suite is None:
            self.events.append("no crypto for suite %04x" % (self.suite12 or 0))
            return
        kind, klen, h, kx = suite
        pms = None
        if kx == "ecdhe" and self.ske and self.ske[0] == "ecdhe":
            pub = bytes(body[1:1 + body[0]])
            k = self.keys.get((self.ske[1], pub))
            if k is not None:
                peer = self.ske[2]
                g = self.ske[1]
                if g == 0x001d:
                    pms = k.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
                elif g == 0x001e:
                    pms = k.exchange(x448.X448PublicKey.from_public_bytes(peer))
                else:
                    curve = {0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[g]
                    pms = k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))
        elif kx == "dhe" and self.ske and self.ske[0] == "dhe":
            yl = int.from_bytes(body[0:2], "big")
            pub = bytes(body[2:2 + yl])
            k = self.keys.get(("dh", pub))
            if k is not None:
                p, x = k
                z = pow(self.ske[3], x, self.ske[1])
                pms = z.to_bytes((p.bit_length() + 7) // 8, "big").lstrip(b"\x00")
        elif kx == "ecdh":
            # RFC 8422 5.10 (RFC 4492 5.10): the pre-master secret is the x coordinate of the ECDH of the client's key and the EC key of the server certificate (static ECDH, 2.1)
            lp = self.leaf_pub()
            k = self.keys.get((self.ecdh_group(), bytes(body[1:1 + body[0]])))
            if k is not None and isinstance(lp, ec.EllipticCurvePublicKey):
                pms = k.exchange(ec.ECDH(), lp)
        elif kx == "rsa":
            el = int.from_bytes(body[0:2], "big")
            pms = self.keys.get(("rsa", bytes(body[2:2 + el])))
        elif kx in ("psk", "ecdhe_psk"):
            # RFC 4279 2: the pre-master secret is uint16 N, N zero octets (or the ECDH value of RFC 5489 2), uint16 N, the PSK; the identity selects the PSK
            il = int.from_bytes(body[0:2], "big")
            ident = bytes(body[2:2 + il])
            psk = PSK_DB.get(ident)
            self.psk_identity = ident
            if psk is None:
                self.events.append("psk identity %r is not configured" % (ident[:20],))
            else:
                other = None
                if kx == "psk":
                    other = bytes(len(psk))
                elif self.ske and self.ske[0] == "ecdhe":
                    q = 2 + il
                    pub = bytes(body[q + 1:q + 1 + body[q]])
                    k = self.keys.get((self.ske[1], pub))
                    if k is not None:
                        g = self.ske[1]
                        peer = self.ske[2]
                        if g == 0x001d:
                            other = k.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
                        elif g == 0x001e:
                            other = k.exchange(x448.X448PublicKey.from_public_bytes(peer))
                        else:
                            curve = {0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[g]
                            other = k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))
                if other is not None:
                    pms = struct.pack(">H", len(other)) + other + struct.pack(">H", len(psk)) + psk
        if pms is None:
            self.events.append("no pre-master secret")
            return
        hh = h
        if self.ems:
            self.master = prf12(hh, pms, b"extended master secret", hashlib.new(hh, self.transcript).digest(), 48)
        else:
            self.master = prf12(hh, pms, b"master secret", self.crandom + self.srandom, 48)
        self.derive_keys12()

    def derive_keys12(self):
        """The key block of the TLS 1.2 connection from self.master (RFC 5246 6.3)."""
        kind, klen, h, kx = SUITES12[self.suite12]
        hh = h
        cbc = CBC_MAC.get(self.suite12)
        if cbc:
            mh, ml = cbc
            kb = prf12(hh, self.master, b"key expansion", self.srandom + self.crandom, 2 * ml + 2 * klen)
            cmk, smk, ck, sk = kb[:ml], kb[ml:2 * ml], kb[2 * ml:2 * ml + klen], kb[2 * ml + klen:]
            self.pend_wr = Dir12("cbc", ck, b"", (mh, cmk), self.etm)
            self.pend_rd = Dir12("cbc", sk, b"", (mh, smk), self.etm)
            return
        n = 2 * klen + (8 if kind in ("aesgcm", "aesccm", "aesccm8") else 24)
        kb = prf12(hh, self.master, b"key expansion", self.srandom + self.crandom, n)
        ck, sk, rest = kb[:klen], kb[klen:2 * klen], kb[2 * klen:]
        il = 4 if kind in ("aesgcm", "aesccm", "aesccm8") else 12
        civ, siv = rest[:il], rest[il:2 * il]
        self.pend_wr = Dir12(kind, ck, civ)
        self.pend_rd = Dir12(kind, sk, siv)

    def finished_verify_12(self, label=b"client finished"):
        if self.master is None:
            return bytes(12)
        return prf12(self.hash, self.master, label, hashlib.new(self.hash, self.transcript).digest(), 12)

    def read_parts(self, ch):
        """head / extensions before key_share / extensions after key_share of a TLS 1.3 ClientHello."""
        try:
            p = 4 + 2 + 32
            p += 1 + ch[p]
            p += 2 + int.from_bytes(ch[p:p + 2], "big")
            p += 1 + ch[p]
            head_end = p
            n = int.from_bytes(ch[p:p + 2], "big")
            p += 2
            start, end = p, p + n
            while p + 4 <= end:
                et, el = struct.unpack(">HH", ch[p:p + 4])
                if et == 51:
                    # RFC 9846 4.1.2: a second ClientHello MUST NOT carry early_data (type 42): the copied extensions leave it out
                    hd = bytearray(ch[4:head_end])
                    hd[2] ^= 0x01      # a modified random (RFC 9846 4.2.2: the second ClientHello is the same without modification)
                    self.parts = {"<ch13_head>": bytes(ch[4:head_end]), "<ch13_head_random>": bytes(hd), "<ch13_exts_a>": _without_early_data(bytes(ch[start:p])),
                                  "<ch13_exts_b>": _without_early_data(bytes(ch[p + 4 + el:end])),
                                  "<ch_ext_key_share>": bytes(ch[p:p + 4 + el])}
                    return
                p += 4 + el
        except Exception as e:
            self.events.append("cannot read ClientHello parts: %r" % (e,))

    def read_key_shares(self, ch):
        """The key_share entries of a ClientHello and the private keys the grammar generated for them."""
        try:
            p = 4 + 2 + 32
            p += 1 + ch[p]
            p += 2 + int.from_bytes(ch[p:p + 2], "big")
            p += 1 + ch[p]
            n = int.from_bytes(ch[p:p + 2], "big")
            p += 2
            end = p + n
            while p + 4 <= end:
                et, el = struct.unpack(">HH", ch[p:p + 4])
                if et == 51:
                    q = p + 6
                    while q + 4 <= p + 4 + el:
                        g, kl = struct.unpack(">HH", ch[q:q + 4])
                        k = self.keys.get((g, bytes(ch[q + 4:q + 4 + kl])))
                        if k is None and g in FFDHE_BITS and kl > 1 and bytes(ch[q + 4:q + 4 + kl]) == b"\x00" * (kl - 1) + b"\x01":
                            k = ("one", kl)      # the invalid share Y = 1 (RFC 9846 4.3.8.1): a server that accepts it computes the shared secret 1^y = 1
                        if k is not None:
                            self.keymap[g] = k
                            if isinstance(k, tuple) and k[0] == "fixed":
                                self.bad_share_groups.add(g)      # a point that is not on the curve (RFC 9846 4.3.8.2)
                        q += 4 + kl
                p += 4 + el
        except Exception as e:
            self.events.append("cannot read key shares: %r" % (e,))

    def shared_secret(self, group, peer):
        k = self.keymap.get(group)
        if k is None:
            return None
        if isinstance(k, tuple) and k[0] == "one":
            return (1).to_bytes(k[1], "big")
        if isinstance(k, tuple) and k[0] == "zero":
            return bytes(k[1])                          # the share Y = p: 0^y = 0
        if isinstance(k, tuple) and k[0] == "fixed":
            return bytes(k[1])                          # the point (x0, 0) of order 2 on a curve of the same form: a server that accepts it and has an odd private key computes x0
        if group == 0x001d:
            return k.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        if group == 0x001e:
            return k.exchange(x448.X448PublicKey.from_public_bytes(peer))
        curve = {0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}.get(group)
        if curve is not None:
            return k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))
        if isinstance(k, tuple):                       # ffdhe: (p, x)
            p, x = k
            return pow(int.from_bytes(peer, "big"), x, p).to_bytes((p.bit_length() + 7) // 8, "big")
        return None

    def traffic(self, secret):
        kind, klen, h, tag = SUITES13[self.suite]
        key = expand_label(h, secret, b"key", b"", klen)
        iv = expand_label(h, secret, b"iv", b"", 12)
        return kind, key, iv, tag

    def derive_handshake(self, group, peer):
        h = self.hash
        zeros = bytes(self.hlen())
        early = hkdf_extract(h, b"", zeros)
        derived = expand_label(h, early, b"derived", hashlib.new(h, b"").digest(), self.hlen())
        ecdhe = self.shared_secret(group, peer)
        if ecdhe is None:
            self.events.append("no shared secret for group %04x" % group)
            return
        self.hs_secret = hkdf_extract(h, derived, ecdhe)
        th = self.th()
        self.c_hs = expand_label(h, self.hs_secret, b"c hs traffic", th, self.hlen())
        self.s_hs = expand_label(h, self.hs_secret, b"s hs traffic", th, self.hlen())
        kind, key, iv, tag = self.traffic(self.s_hs)
        self.rd.set(kind, key, iv, tag, self.s_hs)
        kind, key, iv, tag = self.traffic(self.c_hs)
        self.wr.set(kind, key, iv, tag, self.c_hs)

    def derive_application(self):
        h = self.hash
        derived = expand_label(h, self.hs_secret, b"derived", hashlib.new(h, b"").digest(), self.hlen())
        self.master = hkdf_extract(h, derived, bytes(self.hlen()))
        th = self.th()
        self.c_ap = expand_label(h, self.master, b"c ap traffic", th, self.hlen())
        self.s_ap = expand_label(h, self.master, b"s ap traffic", th, self.hlen())
        self.exporter = expand_label(h, self.master, b"exp master", th, self.hlen())
        kind, key, iv, tag = self.traffic(self.s_ap)
        import copy
        self.rd_hs = copy.copy(self.rd)       # a server that has not yet switched its sending keys (Mbed TLS: only after the client Finished) still writes under these
        self.rd.set(kind, key, iv, tag, self.s_ap)

    def finished_verify_data(self, base):
        h = self.hash
        fk = expand_label(h, base, b"finished", b"", self.hlen())
        return hmac.new(fk, self.th(), h).digest()

    # --- client authentication with a certificate (RFC 9846 4.4.2, 4.4.3; RFC 5246 7.4.6, 7.4.8)
    def cr12_allows(self):
        """The TLS 1.2 CertificateRequest lists the certificate type ecdsa_sign (64) and the pair ecdsa_secp256r1_sha256 (0x0403) that the client's key and certificate use (RFC 5246 7.4.6, C229, C230, C232, C233)."""
        cr = getattr(self, "cr12", None)
        return cr is not None and 64 in cr[0] and 0x0403 in cr[1]

    def cr13_allows(self):
        """The (latest) TLS 1.3 CertificateRequest lists ecdsa_secp256r1_sha256 (RFC 9846 4.4.3, C116)."""
        sa = getattr(self, "cr13_sa", None)
        return sa is not None and 0x0403 in sa

    # --- the leaves of the client authentication messages: the grammar has the structure (lists, lengths, scheme labels), these give the DER bytes and the signature bytes only
    def client_der(self, mode=None):
        """The DER of the client's certificate: "ecdsa" (the ordinary one), "rsa", "badpair" (signed with a pair that the CertificateRequest does not list), "badtype" (a key type that it does not list)."""
        cr = getattr(self, "cr12", None) or ([], [])
        try:
            if mode == "rsa":
                return rsa_credentials()[1]
            if mode == "badpair":
                return cert_badpair(cr[1])
            if mode == "badtype":
                return cert_badtype(cr[0])
        except Exception as e:           # a certificate that the crypto library cannot make: the ordinary one
            self.events.append("client certificate %s: %r" % (mode, e))
        return client_credentials()[1]

    def client_sig12(self, mode=None):
        """The signature bytes (without scheme and length) of the TLS 1.2 CertificateVerify: ECDSA P-256 with SHA-256 over the handshake messages; "bad": wrong in the last byte; "sha1": the same
        bytes under the label ecdsa_sha1 (RFC 9155 5); "rsa": an RSA PKCS#1 v1.5 signature with the RSA key."""
        try:
            if mode == "sha1":
                self.sha1cv, self.sha1cv_real = True, self.cr12_allows()     # RFC 9155 5: the illegal_parameter abort is mandatory only if no second rule is broken (the certificate had signing capability)
                self.sha1cv_first = None; self.sha1cv_wait = True     # the FIRST server alert after this request is the one RFC 9155 5 judges
            if mode == "sha1":
                from cryptography.hazmat.primitives import hashes
                return client_credentials()[0].sign(bytes(self.transcript), ec.ECDSA(hashes.SHA1()))      # a signature that verifies under the label ecdsa_sha1: only RFC 9155 5 is broken
            if mode == "rsa":
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import padding
                return rsa_credentials()[0].sign(bytes(self.transcript), padding.PKCS1v15(), hashes.SHA256())
        except Exception as e:
            self.events.append("client CertificateVerify %s: %r" % (mode, e))
        return self.client_cv_12(mode == "bad")[4:]

    def client_sig13(self, bad=False):
        return self.client_cv_13(bad)[4:]

    def client_cert_list_13(self):
        if not self.cr13_allows():
            return b"\x00\x00\x00"                            # the form without a certificate
        der = client_credentials()[1]
        entry = _u24(len(der)) + der + b"\x00\x00"           # cert_data + empty extensions
        return _u24(len(entry)) + entry

    def client_cert_list_12(self, mode=None):
        cr = getattr(self, "cr12", None) or ([], [])
        try:
            if mode == "rsa":
                der = rsa_credentials()[1]
            elif mode == "badpair":
                der = cert_badpair(cr[1])
            elif mode == "badtype":
                der = cert_badtype(cr[0])
            elif not self.cr12_allows():
                return b"\x00\x00\x00"
            else:
                der = client_credentials()[1]
        except Exception as e:           # a certificate that the crypto library cannot make: the ordinary one
            self.events.append("client certificate %s: %r" % (mode, e))
            der = client_credentials()[1]
        entry = _u24(len(der)) + der
        return _u24(len(entry)) + entry

    def client_ccv_special_record_12(self, mode):
        """CertificateVerify records of the requests that break a rule of RFC 5246 7.4.8 / RFC 9155 5 / RFC 8422: "sha1" labels the signature ecdsa_sha1 (0x0203), "rsa" signs with the RSA key of rsa_credentials."""
        try:
            if mode == "sha1":
                self.sha1cv, self.sha1cv_real = True, self.cr12_allows()     # RFC 9155 5: the illegal_parameter abort is mandatory only if no second rule is broken (the certificate had signing capability)
                self.sha1cv_first = None; self.sha1cv_wait = True     # the FIRST server alert after this request is the one RFC 9155 5 judges
                sig = b"\x02\x03" + self.client_cv_12()[2:]
            else:
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import padding
                sg = rsa_credentials()[0].sign(bytes(self.transcript), padding.PKCS1v15(), hashes.SHA256())
                sig = b"\x04\x01" + struct.pack(">H", len(sg)) + sg
        except Exception as e:
            self.events.append("client CertificateVerify %s: %r" % (mode, e))
            sig = self.client_cv_12()
        hs = b"\x0f" + _u24(len(sig)) + sig
        return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs

    def client_ccv_record_12(self, bad_scheme=False):
        """The CertificateVerify record of the TLS 1.2 client: only after a CertificateRequest that lists what the certificate needs (C233); nothing is sent otherwise (RFC 8422 3: it MUST NOT be sent
        after an empty Certificate)."""
        if not bad_scheme and not self.cr12_allows():
            return b""
        sig = self.client_cv_12()
        if bad_scheme:
            sig = struct.pack(">H", other_scheme((getattr(self, "cr12", None) or ([], []))[1])) + sig[2:]
        hs = b"\x0f" + _u24(len(sig)) + sig
        return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs

    def client_ccv_record_13(self, bad_scheme=False):
        """The protected CertificateVerify record of the TLS 1.3 client: only after a CertificateRequest that lists ecdsa_secp256r1_sha256 (C116); a request of its own labels it with another scheme."""
        if not bad_scheme and not self.cr13_allows():
            return b""
        sig = self.client_cv_13()
        if bad_scheme:
            sig = struct.pack(">H", other_scheme(getattr(self, "cr13_sa", None) or [])) + sig[2:]
        hs = b"\x0f" + _u24(len(sig)) + sig
        enc = self.protect(hs + b"\x16")
        return b"\x17\x03\x03" + struct.pack(">H", len(enc)) + enc

    def client_cv_13(self, bad=False):
        from cryptography.hazmat.primitives import hashes
        key = client_credentials()[0]
        tr = self.pha_tr if self.pha else self.transcript
        th = hashlib.new(self.hash, tr).digest()
        content = b" " * 64 + b"TLS 1.3, client CertificateVerify\x00" + th
        sig = bytearray(key.sign(content, ec.ECDSA(hashes.SHA256())))
        if bad:
            sig[-1] ^= 0x01
        return b"\x04\x03" + struct.pack(">H", len(sig)) + bytes(sig)

    def client_cv_12(self, bad=False):
        from cryptography.hazmat.primitives import hashes
        key = client_credentials()[0]
        sig = bytearray(key.sign(bytes(self.transcript), ec.ECDSA(hashes.SHA256())))
        if bad:
            sig[-1] ^= 0x01
        return b"\x04\x03" + struct.pack(">H", len(sig)) + bytes(sig)

    def pha_ctx_raw(self):
        return bytes(self.pha_ctx) if self.pha_ctx else b"\x00"

    def pha_context(self):
        return bytes([len(self.pha_ctx)]) + self.pha_ctx if self.pha_ctx else b"\x01\x00"

    def client_finished(self):
        if self.pha and self.wr.secret is not None:      # RFC 9846 4.4: Post-Handshake: base key [sender]_application_traffic_secret_N
            fk = expand_label(self.hash, self.wr.secret, b"finished", b"", self.hlen())
            return hmac.new(fk, hashlib.new(self.hash, self.pha_tr).digest(), self.hash).digest()
        if self.c_hs is None:
            return bytes(32)
        return self.finished_verify_data(self.c_hs)

    def client_finished_after_empty_cert(self):
        """The Finished that follows the client's empty Certificate in the SAME record (RFC 9846 5.1): the transcript of the verify_data already holds that Certificate (the layer sees the record only after it is sent)."""
        if self.c_hs is None or self.pha:
            return bytes(32)
        cert = bytes.fromhex("0b00000400000000")
        fk = expand_label(self.hash, self.c_hs, b"finished", b"", self.hlen())
        return hmac.new(fk, self.th(self.transcript + cert), self.hash).digest()

    def key_update(self, d):
        h = self.hash
        nxt = expand_label(h, d.secret, b"traffic upd", b"", self.hlen())
        kind, key, iv, tag = self.traffic(nxt)
        d.set(kind, key, iv, tag, nxt)

    # --- the byte streams
    def on_received(self, data):
        with self.lock:
            self.rbuf += data
            recs, self.rbuf = split_records(self.rbuf)
            for ct, ver, frag in recs:
                self.record("s", ct, frag)
                self.note_server_record(ct, frag)

    def note_server_record(self, ct, frag):
        """The last alert the server sent and nothing after it (RFC 5246 7.2.2 C202, RFC 9846 6.1 C159/C160): audit_ok("closing") reads it when the connection is closed."""
        if ct == 21:
            pt = self.plain.get(("s", bytes(frag)))
            if pt is None:
                encrypted = (self.version == 12 and self.rd12 is not None) or (self.version == 13 and self.rd.active)
                pt = None if encrypted else bytes(frag)
                if pt is None and self.version == 12 and self.reneg is not None and len(frag) in (10, 18) and tolerated("unprotected_alert_after_ccs"):  # [PFB-TLS-T11] see README.md
                    pt = bytes(frag)[-2:]  # [PFB-TLS-T11] see README.md
                    self.s_unprotected_alert = True  # [PFB-TLS-T11] see README.md
            self.s_last_alert = (pt[0], pt[1]) if pt is not None and len(pt) >= 2 else None
            if getattr(self, "sha1cv_wait", False):
                self.sha1cv_wait = False
                self.sha1cv_first = self.s_last_alert
        elif ct == 23 and self.version == 13:
            inner = self.plain.get(("s", bytes(frag)))
            if inner is None:
                self.s_last_alert = None
                return
            i = len(inner)
            while i > 0 and inner[i - 1] == 0:
                i -= 1
            if i and inner[i - 1] == 21 and i >= 3:
                self.s_last_alert = (inner[0], inner[1])
            else:
                self.s_last_alert = None
        elif ct in (22, 23):
            self.s_last_alert = None

    def on_sent(self, data):
        with self.lock:
            self.sbuf += data
            recs, self.sbuf = split_records(self.sbuf)
            for ct, ver, frag in recs:
                self.record("c", ct, frag)

    def record12(self, who, ct, frag):
        if who == "c":
            # RFC 6066 4 (C256, F94): the client's record is longer than the negotiated maximum fragment length (overhead of the explicit nonce and tag allowed)
            # (final decision: only the 2^9 case has a receiver limit, 805 octets; for 1024, 2048, 4096 every reply is accepted)
            self.mfl_req = bool(getattr(self, "mfl", None) == 512 and ct == 23 and len(frag) > 805)
        if who == "s" and getattr(self, "mfl", None) and ct in (22, 23) and self.rd12 is None and len(frag) > self.mfl:
            # RFC 6066 4: after max_fragment_length was negotiated no fragment larger than the negotiated length is sent
            self.problem("mfl", "plaintext fragment of %d bytes after max_fragment_length %d" % (len(frag), self.mfl))
        if ct == 20 and who == "s" and getattr(self, "sh12_ticket", False) and not getattr(self, "nst12_seen", False) and self.rd12 is None:
            # RFC 5077 3.3: the server sends a NewSessionTicket before its ChangeCipherSpec when it announced the extension
            self.problem("nst12", "session_ticket extension in the ServerHello but no NewSessionTicket before the ChangeCipherSpec")
        if ct == 20:
            old = self.wr12 if who == "c" else self.rd12
            if old is not None:
                # a ChangeCipherSpec inside a renegotiation is protected under the current state (RFC 5246 6.2.3, 7.1)
                try:
                    self.plain[(who, frag)] = old.open(ct, frag)
                except Exception as e:
                    self.events.append("%s protected ChangeCipherSpec not decryptable: %r" % (who, e))
                old.seq += 1
            if who == "c":
                self.wr12 = self.pend_wr
            else:
                self.rd12 = self.pend_rd
            return
        d = self.wr12 if who == "c" else self.rd12
        if d is None:
            if ct == 22:
                self.hsbuf[who] += frag
                msgs, self.hsbuf[who] = split_hs(self.hsbuf[who])
                for m in msgs:
                    self.hs_message(who, m)
            return
        try:
            pt = d.open(ct, frag)
        except Exception as e:
            self.events.append("%s TLS 1.2 record not decryptable: %r" % (who, e))
            try:
                _log("DECFAIL who=%s ct=%d seq=%d kind=%s key=%s iv=%s frag=%s" % (who, ct, d.seq, d.kind, d.key.hex(), d.iv.hex(), bytes(frag).hex()))
            except Exception:
                pass
            d.seq += 1
            return
        d.seq += 1
        if len(pt) > 16384 + 1024:      # RFC 5246 6.2.2 (C193): TLSCompressed.length is at most 2^14 + 1024: the record does not parse
            self.events.append("%s TLS 1.2 record: decrypted fragment of %d octets" % (who, len(pt)))
            self.plain[(who, frag)] = pt
            if who == "s":
                self.problem("len12", "decrypted TLS 1.2 fragment of %d octets exceeds 2^14 + 1024" % len(pt))
            return
        self.plain[(who, frag)] = pt
        _log("%s TLS 1.2 record type %d -> %r" % (who, ct, pt[:150].hex()))
        if ct == 21 and who == "s" and self.reneg == "bad" and self.sec_first and len(pt) >= 2:
            # RFC 5746 3.7, 3.4 (C284, C289, final decision): the secure_renegotiation flag is TRUE and the renegotiation ClientHello is wrong: the server MUST abort the handshake, which is (RFC 5746 3)
            # a fatal handshake_failure alert and the end of the connection; the FIRST alert must be that alert, later alerts (close_notify, a repeated alert) do not undo the abort
            if not getattr(self, "reneg_alert1", False):
                self.reneg_alert1 = True
                if pt[0] == 2 and pt[1] == 40:
                    self.reneg_abort = True
                else:
                    self.problem("reneg_bad", "the first alert after a wrong renegotiation ClientHello is no fatal handshake_failure alert")
        if ct == 22 and who == "s" and self.reneg == "bad" and self.sec_first and pt[:1] != b"\x00":
            self.problem("reneg_bad", "a handshake message after a wrong renegotiation ClientHello")
        if ct == 22:
            self.hsbuf[who + "e"] = self.hsbuf.get(who + "e", b"") + pt
            msgs, self.hsbuf[who + "e"] = split_hs(self.hsbuf[who + "e"])
            for m in msgs:
                self.hs_message(who, m)

    def record(self, who, ct, frag):
        if who == "c":
            self.hrr_pending_ccs = False
        if who == "s" and getattr(self, "ccs13_first", None) == "pending":
            self.ccs13_first = "done"
            ci = self.ch1info
            if ci is not None and ci.get("sid") and ct != 20:
                self.problem("ccs13", "no change_cipher_spec directly after the first handshake message (ServerHello or HelloRetryRequest)")
        if who == "s" and ct == 20:
            self.s_ccs_seen = True
        if who == "s" and ct == 23 and self.version == 13 and not getattr(self, "ccs_checked", False):
            # RFC 9846 D.4: if the client sent a non-empty legacy_session_id the server MUST send a change_cipher_spec record before its first protected record
            self.ccs_checked = True
            ci = self.ch1info
            if ci is not None and ci.get("sid") and not getattr(self, "s_ccs_seen", False):
                self.problem("ccs13", "no change_cipher_spec although the ClientHello had a non-empty legacy_session_id")
        if self.version == 12 or (self.version is None and ct == 22 and False):
            return self.record12(who, ct, frag)
        d = self.rd if who == "s" else self.wr
        if ct == 22 and not d.active:
            self.hsbuf[who] += frag
            msgs, self.hsbuf[who] = split_hs(self.hsbuf[who])
            for m in msgs:
                self.hs_message(who, m)
            return
        if ct == 23 and d.active and self.version == 13:
            try:
                inner = d.open(frag)
            except Exception as e:                    # not decryptable: bad_record_mac for the receiver
                nd = None
                if who == "s" and d.secret is not None:
                    # RFC 9846 4.6.3: a server that was asked to update (update_requested) switches its sending keys; its own
                    # KeyUpdate may not be visible to us yet (or come after an alert): the record may be under the next keys.
                    secret = d.secret
                    for _ in range(2):
                        secret = expand_label(self.hash, secret, b"traffic upd", b"", self.hlen())
                        cand = Dir()
                        kind, key, iv, tag = self.traffic(secret)
                        cand.set(kind, key, iv, tag, secret)
                        try:
                            inner = cand.open(frag)
                            nd = cand
                            break
                        except Exception:
                            continue
                if nd is None and who == "s" and getattr(self, "rd_hs", None) is not None:
                    cand = self.rd_hs
                    try:
                        inner = cand.open(frag)
                        cand.seq += 1
                        self.plain[(who, frag)] = inner
                        self.events.append("server record under the handshake keys after its Finished")
                        i = len(inner)
                        while i > 0 and inner[i - 1] == 0:
                            i -= 1
                        if i and inner[i - 1] == 22:
                            self.hsbuf[who] += inner[:i - 1]
                            msgs, self.hsbuf[who] = split_hs(self.hsbuf[who])
                            for m in msgs:
                                self.hs_message(who, m)
                        return
                    except Exception:
                        pass
                if nd is None:
                    self.events.append("%s record not decryptable: %r" % (who, e))
                    if who == "c":
                        d.seq += 1
                    return
                self.rd = d = nd
                self.events.append("server keys advanced (key update not seen)")
            d.seq += 1
            self.plain[(who, frag)] = inner
            _log("%s record %d bytes -> inner %d bytes, type %d, head %r" % (who, len(frag), len(inner), inner[-1] if inner[-1] else -1, inner[:6]))
            i = len(inner)
            while i > 0 and inner[i - 1] == 0:
                i -= 1
            if i == 0:
                return
            itype, content = inner[i - 1], inner[:i - 1]
            if itype == 23 and who == "s" and getattr(self, "ku_pending", False):
                self.problem("ku133", "application data of the server after the client's KeyUpdate (update_requested) and before the server's own KeyUpdate")
            if itype == 22:
                self.hsbuf[who] += content
                msgs, self.hsbuf[who] = split_hs(self.hsbuf[who])
                for m in msgs:
                    first = m[0]
                    if who == "c" and first == 24:    # KeyUpdate sent: our write keys change (RFC 9846 4.6.3)
                        if len(m) >= 5 and m[4] == 1:
                            self.ku_pending = True    # update_requested: the server MUST send its KeyUpdate before its next application data record (C133)
                        self.hs_message(who, m)
                        self.key_update(self.wr)
                        continue
                    if who == "s" and first == 24:
                        self.ku_pending = False
                        self.hs_message(who, m)
                        self.key_update(self.rd)
                        continue
                    before = self.server_finished_seen
                    was_pha = self.pha
                    self.hs_message(who, m)
                    if who == "c" and first == 20 and self.c_ap is not None and not was_pha:
                        # our Finished was sent: the write keys change to the application traffic keys
                        kind, key, iv, tag = self.traffic(self.c_ap)
                        self.wr.set(kind, key, iv, tag, self.c_ap)
                        self.resumption = expand_label(self.hash, self.master, b"res master", self.th(), self.hlen())
            return
        if ct == 23 and who == "c" and d.active:
            d.seq += 1

    def session_id32(self):
        """The session id of the latest TLS 1.2 ServerHello when it has 32 octets, otherwise a random one (the server then refuses the resumption, RFC 5246 7.3)."""
        sh = self.sh12info
        if sh is not None and len(sh.get("sid", b"")) == 32 and self.suite12 in ECDHE12_CODES and self.version == 12:
            return bytes(sh["sid"])      # only the session of an ECDHE connection is resumed: the flights of the grammar after the ServerHello are the certificate ones
        return os.urandom(32)

    def session_suite(self):
        """The cipher suite a renegotiation / resumption ClientHello offers: the suite of the connection when it is an ECDHE one
        (the ServerHello rules of the grammar know those). After any other connection (PSK, static or finite-field DH, TLS 1.3) the
        hello offers only TLS_NULL_WITH_NULL_NULL, which no server negotiates (RFC 5246 A.5): the server answers handshake_failure
        (RFC 5246 7.4.1.2), the one reply the renegotiation rules know for such a connection."""
        if self.suite12 in ECDHE12_CODES and self.version == 12:
            return struct.pack(">H", self.suite12)
        return b"\x00\x00"

    def ecdh_group(self):
        """The group of the client's ECDH value (RFC 8422 5.7): the curve of the ServerKeyExchange; after a static ECDH suite (RFC 8422 2.1, no ServerKeyExchange) the curve of the server certificate's key."""
        suite = SUITES12.get(self.suite12 or 0)
        if suite and suite[3] == "ecdh":
            kind = self.leaf_kind or ""
            return {"secp256r1": 0x0017, "secp384r1": 0x0018, "secp521r1": 0x0019}.get(kind[3:], 0x0017)
        if self.ske and self.ske[0] == "ecdhe" and self.ske[1] in (0x0017, 0x0018, 0x0019, 0x001d, 0x001e):
            return self.ske[1]
        return 0x001d

    def sh12_extended(self):
        """True when the TLS 1.2 ServerHello carried an extension block with at least one extension (an extended hello, RFC 6066 9)."""
        sh = self.sh12info
        return bool(sh is not None and sh.get("exts"))

    def ext_alert_desc(self):
        """RFC 6066 9 (C265, F101): the alerts 111..114 are sent only to a peer that sent an extended hello; otherwise handshake_failure."""
        if self.sh12_extended():
            return bytes([111 + os.urandom(1)[0] % 4])
        return b"\x28"

    def protect12(self, ct, inner, mode=None):
        with self.lock:
            if self.wr12 is None:
                return b"\x00" * (len(inner) + 24)
            return self.wr12.seal(ct, inner, mode)

    def protect(self, inner):
        with self.lock:
            if not self.wr.active:
                return b"\x00" * (len(inner) + 16)
            return self.wr.seal(inner)

    def unprotect(self, fragment):
        with self.lock:
            r = self.plain.get(("s", bytes(fragment)))
            if r is None:
                _log("unprotect MISS %d bytes %r; events=%r" % (len(fragment), bytes(fragment[:12]), self.events[-4:]))
                return b""
            return r


# ----------------------------------------------------------------------------------------------------------------------
# Audit of the server's messages against the ClientHello and the session (checks of mandatory requirements on received
# messages that relate several values; the grammar's `where` clauses ask ok("name") for the message they follow).
# ----------------------------------------------------------------------------------------------------------------------
SIG_SHA1 = (0x0201, 0x0202, 0x0203)
# extension types registered when RFC 9846 was written (Table 1 lists where they may appear)
KNOWN_EXT_TYPES = (set(range(0, 58)) - {36, 37, 38, 39, 40}) | {65281}

SIG_MD5_OR_SHA224 = tuple(h << 8 | s for h in (1, 3) for s in range(1, 4))
EE_ALLOWED = {0, 1, 10, 14, 15, 16, 19, 20, 42}              # RFC 9846 4.2 table: extensions of EncryptedExtensions
DOWNGRADE = (b"DOWNGRD\x01", b"DOWNGRD\x00")
ECDHE12_CODES = {0xc009, 0xc00a, 0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af}
AEAD12_CODES = {0xc02d, 0xc02e, 0xc031, 0xc032, 0x00a8, 0x00a9, 0xccab, 0xc0a4, 0xc0a5, 0xc0a8, 0xc0a9, 0xccac, 0xd001, 0xd002, 0xd003, 0xd005, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0xc09c, 0xc09d, 0xc09e, 0xc09f, 0x009c, 0x009d, 0x009e, 0x009f, 0xccaa}

def parse_exts(b):
    """Extension block (with its 2-byte length) -> list of (type, data); None when it is malformed."""
    if len(b) < 2:
        return None
    n = int.from_bytes(b[:2], "big")
    p, out = b[2:2 + n], []
    if len(p) != n:
        return None
    while len(p) >= 4:
        et, el = struct.unpack(">HH", p[:4])
        if len(p) < 4 + el:
            return None
        out.append((et, p[4:4 + el]))
        p = p[4 + el:]
    return out if not p else None

def parse_hello_body(body, client):
    """ClientHello / ServerHello body -> dict."""
    d = {"version": body[0:2], "random": body[2:34]}
    sl = body[34]
    d["sid"] = body[35:35 + sl]
    p = 35 + sl
    if client:
        n = int.from_bytes(body[p:p + 2], "big")
        d["suites"] = [bytes(body[p + 2 + i:p + 4 + i]) for i in range(0, n, 2)]
        p += 2 + n
        cl = body[p]
        d["comp"] = body[p + 1:p + 1 + cl]
        p += 1 + cl
    else:
        d["suite"] = bytes(body[p:p + 2])
        d["comp"] = body[p + 2:p + 3]
        p += 3
    d["exts"] = parse_exts(body[p:]) if len(body) > p else []
    return d

def u16list(b):
    n = int.from_bytes(b[:2], "big")
    return [bytes(b[2 + i:4 + i]) for i in range(0, n, 2)]

def verify_signature(pub, scheme, sig, data):
    """Verifies a TLS signature (RFC 9846 4.2.3, RFC 5246 7.4.1.4.1); True / False, None if the scheme is unknown."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, ed25519, ed448
    H = {1: hashes.MD5, 2: hashes.SHA1, 3: hashes.SHA224, 4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}
    try:
        hi, lo = scheme >> 8, scheme & 0xff
        if scheme in (0x0807,):
            pub.verify(sig, data); return True
        if scheme in (0x0808,):
            pub.verify(sig, data); return True
        if hi == 8 and lo in (4, 5, 6, 9, 10, 11):
            h = {4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512, 9: hashes.SHA256, 10: hashes.SHA384, 11: hashes.SHA512}[lo]()
            pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size), h)
            return True
        if hi in H and lo == 1:
            pub.verify(sig, data, padding.PKCS1v15(), H[hi]())
            return True
        if hi in H and lo == 3:
            pub.verify(sig, data, ec.ECDSA(H[hi]()))
            return True
    except Exception:
        return False
    return None

def _der(b, i=0):
    l = b[i + 1]; j = i + 2
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(b[j:j + n], "big"); j += n
    return b[i], j, j + l

def _oid_str(c):
    c = bytes(c)
    if not c:
        return ""
    out = [c[0] // 40, c[0] % 40]; v = 0
    for x in c[1:]:
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80:
            out.append(v); v = 0
    return ".".join(map(str, out))

OID_HASH = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512", "1.3.14.3.2.26": "sha1"}
HASH_LEN = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
OID_PSS = "1.2.840.113549.1.1.10"

def spki_of(der):
    """(algorithm OID, parameters, public key bits) of a certificate's SubjectPublicKeyInfo, read from the DER (no key loading)."""
    b = bytes(der)
    t, s_, e = _der(b); t, s_, e = _der(b, s_)
    i = s_
    t, a, z = _der(b, i)
    if t == 0xa0:
        i = z
    for _ in range(5):
        t, a, z = _der(b, i); i = z
    t, a, z = _der(b, i)
    t1, a1, z1 = _der(b, a)
    t2, a2, z2 = _der(b, a1)
    t3, a3, z3 = _der(b, z1)
    return _oid_str(b[a2:z2]), b[z2:z1], b[a3 + 1:z3]

def pss_params(params):
    """(hash, mgf1 hash, salt length) of RSASSA-PSS-params, None when absent (RFC 4055 3.1)."""
    params = bytes(params)
    if not params or params[0] != 0x30:
        return None
    t, s_, e = _der(params); i = s_; h = "sha1"; mgf = "sha1"; salt = 20
    while i < e:
        t, a, z = _der(params, i)
        if t == 0xa0:
            t1, a1, z1 = _der(params, a); t2, a2, z2 = _der(params, a1); h = OID_HASH.get(_oid_str(params[a2:z2]))
        elif t == 0xa1:
            t1, a1, z1 = _der(params, a); t2, a2, z2 = _der(params, a1)
            t3, a3, z3 = _der(params, z2); t4, a4, z4 = _der(params, a3); mgf = OID_HASH.get(_oid_str(params[a4:z4]))
        elif t == 0xa2:
            t1, a1, z1 = _der(params, a); salt = int.from_bytes(params[a1:z1], "big")
        i = z
    return h, mgf, salt

SIG_OID_SCHEMES = {"1.2.840.113549.1.1.11": (0x0401,), "1.2.840.113549.1.1.12": (0x0501,), "1.2.840.113549.1.1.13": (0x0601,), "1.2.840.113549.1.1.5": (0x0201,),
                   "1.2.840.10045.4.3.2": (0x0403,), "1.2.840.10045.4.3.3": (0x0503,), "1.2.840.10045.4.3.4": (0x0603,), "1.2.840.10045.4.1": (0x0203,),
                   "1.3.101.112": (0x0807,), "1.3.101.113": (0x0808,), "1.2.840.113549.1.1.4": (0x0101,)}

def cert_schemes(cert):
    """The SignatureScheme values a certificate's signature stands for (RSASSA-PSS: the rsae and pss variants of its hash)."""
    oid = cert.signature_algorithm_oid.dotted_string
    if oid == OID_PSS:
        try:
            h = pss_params(cert.signature_algorithm_parameters_bytes if hasattr(cert, "signature_algorithm_parameters_bytes") else b"")
        except Exception:
            h = None
        return {0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b}
    return set(SIG_OID_SCHEMES.get(oid, ()))

def deprecated_pair(x):
    """RFC 9846 4.3.3: MD5 and SHA-224 hashes and DSA signatures MUST NOT be offered or negotiated."""
    return (x >> 8) in (1, 3) or ((x >> 8) < 8 and (x & 0xff) == 2)

def key_kind(pub):
    from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ed448
    if isinstance(pub, rsa.RSAPublicKey):
        return "rsa"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ec:" + pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "ed448"
    return "other"

def scheme_fits_key(scheme, kind, tls12=False):
    if tls12:                                          # RFC 5246 7.4.1.4.1: hash + signature algorithm; the curve of an ECDSA key is not tied to the hash
        sig = scheme & 0xff
        if scheme >> 8 == 8:
            return kind in ("rsa", "rsa-pss") if sig in (4, 5, 6, 9, 10, 11) else (kind == "ed25519" if sig == 7 else kind == "ed448" if sig == 8 else False)
        return kind == "rsa" if sig == 1 else kind.startswith("ec:") if sig == 3 else False      # DSA (2) and anonymous (0) fit no key of the server
    if scheme in (0x0804, 0x0805, 0x0806):
        return kind == "rsa"
    if scheme in (0x0401, 0x0501, 0x0601):
        return kind == "rsa"
    if scheme in (0x0403, 0x0503, 0x0603):
        return kind == {0x0403: "ec:secp256r1", 0x0503: "ec:secp384r1", 0x0603: "ec:secp521r1"}[scheme]
    if scheme == 0x0807:
        return kind == "ed25519"
    if scheme == 0x0808:
        return kind == "ed448"
    return True

FFDHE_BITS = {0x0100: 2048, 0x0101: 3072, 0x0102: 4096, 0x0103: 6144, 0x0104: 8192}

def _obsolete_group(g):
    """RFC 9846 B.3.1.4: the obsolete_RESERVED NamedGroup ranges."""
    return 0x0001 <= g <= 0x0016 or 0x001a <= g <= 0x001c or 0xff01 <= g <= 0xff02

GROUP_CURVE = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1"}

def _audit_mixin(cls):
    def problem(self, name, why=""):
        if name not in self.problems:
            self.problems.append(name)
        self.events.append("audit %s: %s" % (name, why))
        _log("audit %s: %s" % (name, why))

    def ok(self, name):
        if name == "mfl_overflow":
            # RFC 6066 4 (C256): data after a record above the negotiated fragment length is no record_overflow alert; RFC 5746 3.7 (C284, C289): nor is application data the abort that a wrong renegotiation ClientHello needs
            return not getattr(self, "mfl_req", False) and not (self.reneg == "bad" and self.sec_first)
        if name == "reneg_silence":
            # RFC 5746 3.7 (C284, C289): silence after a wrong renegotiation ClientHello is no abort; RFC 6066 4: nor is silence after a record above the negotiated maximum fragment length
            if getattr(self, "mfl_req", False):
                return False
            return not (self.reneg == "bad" and self.sec_first)      # the abort is a fatal handshake_failure alert and the end of the connection: silence, or an alert and then silence, stay connected
        if name == "sha1cv":
            # RFC 9155 5 (C359): after a SHA-1 CertificateVerify that follows a real client certificate with signing capability the server MUST abort with illegal_parameter; with an empty Certificate the
            # request breaks RFC 5246 7.4.8 as well (the CertificateVerify is unexpected): every alert is accepted
            if not getattr(self, "sha1cv", False) or not getattr(self, "sha1cv_real", False):
                return True
            # RFC 9155 5 + RFC 5246 7.2.2 (final decision, as for reneg_bad): the abort is a fatal illegal_parameter alert and the end of the connection; the FIRST alert must be that alert,
            # later alerts (close_notify, a repeated alert) and the close do not undo it
            la = getattr(self, "sha1cv_first", None)
            return la is not None and la[0] == 2 and la[1] == 47
        if name == "closing":
            if getattr(self, "s_unprotected_alert", False) and self.s_last_alert is not None and self.s_last_alert[0] == 2:  # [PFB-TLS-T11] see README.md
                return True  # [PFB-TLS-T11] see README.md
            ci = getattr(self, "ch1info", None)
            if getattr(self, "ccs13_first", None) == "pending" and ci is not None and ci.get("sid"):
                return False
            if "ccs13" in self.problems:
                return False
            # RFC 5246 7.2.2 (C202): the alert that precedes an immediate close is fatal or close_notify; RFC 9846 6.1 (C159): user_canceled is followed by close_notify
            la = getattr(self, "s_last_alert", None)
            if getattr(self, "mfl_req", False) and (la is None or la[1] != 22):
                return False
            if self.reneg == "bad" and self.sec_first and not getattr(self, "reneg_abort", False):
                return False          # RFC 5746 3.4, 3.7: a close without the fatal handshake_failure alert is no abort
            if la is not None and ((la[0] != 2 and la[1] != 0) or (self.version == 13 and la[1] == 90)):
                return False
        return name not in self.problems

    def check_exts(self, tag, exts, offered_types, allowed=None, extra_ok=()):
        """Common rules of extension blocks (RFC 9846 4.3: no duplicates, only offered types, only the types the message allows)."""
        if exts is None:
            self.problem(tag, "malformed extension block"); return
        types = [t for t, _ in exts]
        if len(set(types)) != len(types):
            self.problem(tag, "duplicate extension type")
        for t in types:
            if t not in offered_types and t not in extra_ok:
                self.problem(tag, "extension %d not offered" % t)
            if allowed is not None and t not in allowed:
                self.problem(tag, "extension %d not allowed here" % t)

    def offered(self):
        ci = self.chlast
        return set(t for t, _ in ci["exts"]) if ci and ci["exts"] else set()

    def audit(self, who, msg):
        try:
            self._audit(who, msg)
        except Exception as e:
            self.events.append("audit error %r" % (e,))

    def _audit(self, who, msg):
        t = msg[0]
        body = msg[4:]
        if who == "c" and t == 1:
            ci = parse_hello_body(body, True)
            ci["hs"] = msg
            if self.ch1info is None:
                self.ch1info = ci
            if self.sh12info is not None and self.rd12 is not None and self.version == 12:
                exr = dict(ci["exts"] or [])
                good = (b"\x00\xff" not in ci["suites"]) and exr.get(0xff01) == bytes([len(self.client_vd)]) + self.client_vd
                self.reneg_alert1 = False; self.reneg_abort = False
                self.reneg = "13offer" if 43 in exr else "good" if good else "bad"      # a ClientHello that offers TLS 1.3 inside the connection is neither
            self.chlast = ci
            ex = dict(ci["exts"] or [])
            ci["sigalgs"] = [int.from_bytes(x, "big") for et, ed in (ci["exts"] or []) if et == 13 for x in u16list(ed)]
            ci["groups"] = [x for et, ed in (ci["exts"] or []) if et == 10 for x in u16list(ed)]
            e11 = dict(ci["exts"] or []).get(11)
            ci["ecpf"] = None if e11 is None else list(e11[1:])
            ci["sigalgs_cert"] = [int.from_bytes(x, "big") for et, ed in (ci["exts"] or []) if et == 50 for x in u16list(ed)]
            ci["sv"] = [bytes(x) for x in u16list(b"\x00" + ex[43])] if False else ([bytes(ex[43][1 + i:3 + i]) for i in range(0, ex[43][0], 2)] if 43 in ex and ex[43] else [])
            ks = []
            if 51 in ex and len(ex[51]) >= 2:
                q = ex[51][2:]
                while len(q) >= 4:
                    g, kl = struct.unpack(">HH", q[:4])
                    ks.append(bytes(q[:2])); q = q[4 + kl:]
            ci["ks"] = ks
            return
        ci = self.chlast
        if ci is None:
            return
        if who == "c" and t == 11:
            return
        if who != "s":
            return
        offered = self.offered()
        if t == 2:
            sh = parse_hello_body(body, False)
            is_hrr = sh["random"] == HRR_RANDOM
            if sh["random"] == ci.get("random"):
                self.problem("hrr" if is_hrr else "sh13" if (dict(sh["exts"] or []).get(43) == b"\x03\x04") else "sh12", "server random equals the client random")
            exts = sh["exts"]
            ex = dict(exts or [])
            if ex.get(43) == b"\x03\x04" and self.version == 12 and self.fin12_done:
                self.problem("reneg13", "a TLS 1.3 ServerHello during the renegotiation of a TLS 1.2 connection")      # RFC 9846 4.2.2
            if 43 in ex and ex[43] == b"\x03\x04":
                tag = "hrr" if is_hrr else "sh13"
                if ci["sv"] and b"\x03\x04" not in ci["sv"]:
                    self.problem(tag, "selected version 0x0304 not in the offered supported_versions")     # RFC 9846 4.3.1
                if sh["sid"] != ci["sid"]:
                    self.problem(tag, "legacy_session_id_echo differs")
                if sh["suite"] not in ci["suites"]:
                    self.problem(tag, "cipher_suite not offered")
                if sh["comp"] != b"\x00":
                    self.problem(tag, "compression")
                if is_hrr:
                    self.check_exts(tag, exts, offered, extra_ok=(44,))
                    self.hrr_suite = sh["suite"]
                    first = self.ch1info
                    if 51 in ex:
                        g = bytes(ex[51][:2])
                        if g not in first["groups"] or g in first["ks"]:
                            self.problem(tag, "selected_group not usable")
                        if _obsolete_group(int.from_bytes(g, "big")):
                            self.problem(tag, "selected_group is obsolete_RESERVED")      # RFC 9846 B.3.1.4
                    elif 44 not in ex:
                        self.problem(tag, "HelloRetryRequest requests no change")
                    if 44 in ex and len(ex[44]) < 3:
                        self.problem(tag, "empty cookie")
                    if 41 in ex or 45 in ex:
                        self.problem(tag, "extension not allowed")
                else:
                    self.check_exts(tag, exts, offered, allowed={43, 51, 41})
                    if self.hrr_suite is not None and sh["suite"] != self.hrr_suite:
                        self.problem(tag, "cipher_suite differs from the HelloRetryRequest")
                    if 51 in ex:
                        g = bytes(ex[51][:2])
                        if g not in ci["ks"]:
                            self.problem(tag, "key_share group has no share in the ClientHello")
                        if g not in ci["groups"] and all(k in ci["groups"] for k in ci["ks"]):    # (not after a ClientHello that itself breaks the rule)
                            self.problem(tag, "key_share group not in supported_groups")
                        kx = ex[51][4:]
                        gi = int.from_bytes(g, "big")
                        if _obsolete_group(gi):
                            self.problem(tag, "key_share group is obsolete_RESERVED")      # RFC 9846 B.3.1.4
                        if gi in FFDHE_BITS:
                            nb = FFDHE_BITS[gi]
                            y = int.from_bytes(kx, "big")
                            # RFC 9846 4.3.8.1: 1 < Y < p-1, encoded to the size of p; p has 64 leading one bits (RFC 7919 A), so a Y with them all set is not below p - 1
                            if len(kx) != nb // 8 or y <= 1 or (y >> (nb - 64)) == (1 << 64) - 1:
                                self.problem(tag, "invalid FFDHE key_exchange")
                        if gi in self.bad_share_groups:
                            self.problem(tag, "the server accepts a client key_share that is not a point on the curve")      # RFC 9846 4.3.8.2: peers MUST validate each other's public value
                        if gi in GROUP_CURVE:
                            try:
                                ec.EllipticCurvePublicKey.from_encoded_point({0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[gi], bytes(kx))
                            except Exception:
                                self.problem(tag, "invalid EC point")
                        elif gi in (0x001d, 0x001e) and len(kx) != (32 if gi == 0x001d else 56):
                            self.problem(tag, "invalid key_exchange length")
                    if 41 in ex and 41 not in offered:
                        self.problem(tag, "pre_shared_key not offered")
            elif not is_hrr:
                # TLS 1.2 ServerHello (RFC 5246 7.4.1.3)
                tag = "sh12"
                self.sh12info = sh
                self.sh12_ticket = 35 in dict(sh["exts"] or [])      # RFC 5077 3.2: the extension announces a NewSessionTicket
                self.nst12_seen = False
                mf = dict(sh["exts"] or []).get(1)
                self.mfl = {1: 512, 2: 1024, 3: 2048, 4: 4096}.get(mf[0]) if mf and len(mf) == 1 else None     # RFC 6066 4: the negotiated fragment length
                if sh["version"] != b"\x03\x03":
                    self.problem(tag, "server_version")
                if sh["suite"] not in ci["suites"]:
                    self.problem(tag, "cipher_suite not offered")
                if ci["sv"] and b"\x03\x03" not in ci["sv"]:
                    self.problem(tag, "version 0x0303 not in the offered supported_versions")      # RFC 9846 4.2.1: the version the server selects is one the client listed
                if self.fin12_done and self.reneg == "good":
                    # RFC 5746 3.5/3.7 (C280, C285, C286, C291): a secure renegotiation ServerHello carries renegotiation_info = client_verify_data || server_verify_data;
                    # RFC 5746 4.2 (C292): without secure renegotiation (the first ServerHello had none) it carries none
                    rv = dict(sh["exts"] or []).get(0xff01)
                    if self.sec_first:
                        if rv is None or rv != bytes([len(self.client_vd + self.server_vd)]) + self.client_vd + self.server_vd:
                            self.problem("reneg13", "renegotiation_info of the renegotiation ServerHello is not client_verify_data || server_verify_data")
                    elif rv is not None:
                        self.problem("reneg13", "renegotiation_info in a legacy renegotiation ServerHello")
                if self.sec_first is None:
                    self.sec_first = bool(sh["exts"]) and 0xff01 in dict(sh["exts"])
                scsv = b"\x00\xff" in ci["suites"]
                self.check_exts(tag, exts, offered, allowed=None, extra_ok=(0xff01,) if scsv else ())
                if exts is not None:
                    for et, ed in exts:
                        if et == 13 or et in (41, 42, 43, 44, 45, 47, 48, 49, 51):      # TLS 1.3 / client-only extensions (RFC 9846 4.3 Table 1)
                            self.problem(tag, "extension %d" % et)
                        if et == 0 and ed != b"":
                            self.problem(tag, "server_name data")
                        if et == 5 and ed != b"":
                            self.problem(tag, "status_request data of a ServerHello")      # RFC 6066 8: the extension_data is empty
                        if et == 3 and ed != b"":
                            self.problem(tag, "trusted_ca_keys data of a ServerHello")      # RFC 6066 6 (C260): the extension_data of the server's trusted_ca_keys extension SHALL be empty
                        if et == 0xff01 and not self.fin12_done and ed != b"\x00":
                            self.problem(tag, "renegotiation_info of the initial handshake")
                        if et == 11 and not (len(ed) >= 1 and b"\x00" in ed[1:]):
                            self.problem(tag, "ec_point_formats without uncompressed")
                        if et == 1 and ed != dict(ci["exts"]).get(1):
                            self.problem(tag, "max_fragment_length differs")
                        if et == 16:
                            n = int.from_bytes(ed[:2], "big")
                            if len(ed) != 2 + n or n < 2 or ed[2] != n - 1:
                                self.problem(tag, "ALPN list not one name")
                        if et == 35 and ed != b"":
                            self.problem(tag, "session ticket data")
                        if et == 22 and int.from_bytes(sh["suite"], "big") in AEAD12_CODES:
                            self.problem(tag, "encrypt_then_mac with an AEAD suite")
                        if et == 23 and ed != b"":
                            self.problem(tag, "extended_master_secret data")
                    if 23 in dict(exts) and 23 not in offered:
                        self.problem(tag, "extended_master_secret not offered")
                if ci["sv"] and b"\x03\x04" in ci["sv"] and sh["random"][-8:] in DOWNGRADE:
                    self.downgrade = True      # RFC 9846 4.2.3: a TLS 1.3 client MUST abort with illegal_parameter (the grammar's next request is that alert)
            return
        if t == 8 and self.version == 13:
            exts = parse_exts(body)
            self.check_exts("ee", exts, offered, allowed=EE_ALLOWED)
            for et, ed in exts or []:
                if et == 0 and ed != b"":
                    self.problem("ee", "server_name data")
                if et == 1 and ed != dict(ci["exts"]).get(1):
                    self.problem("ee", "max_fragment_length differs")
                if et == 16:
                    n = int.from_bytes(ed[:2], "big")
                    if len(ed) != 2 + n or n < 2 or ed[2] != n - 1:
                        self.problem("ee", "ALPN list not one name")
                if et == 10 and len(set(u16list(ed))) != len(u16list(ed)):
                    self.problem("ee", "duplicate groups")
            return
        if t == 13 and self.version == 13:
            ctx_len = body[0]
            if self.server_finished_seen:                  # RFC 9846 4.6.2: post-handshake authentication
                if 49 not in dict(ci["exts"] or []):
                    self.problem("cr13", "post-handshake CertificateRequest without post_handshake_auth")
                if ctx_len == 0:
                    self.problem("cr13", "empty certificate_request_context of a post-handshake CertificateRequest")
                if bytes(body[1:1 + ctx_len]) in getattr(self, "pha_used", set()):
                    self.problem("cr13", "certificate_request_context not unique")
                self.__dict__.setdefault("pha_used", set()).add(bytes(body[1:1 + ctx_len]))
            elif ctx_len != 0:
                self.problem("cr13", "certificate_request_context of the handshake CertificateRequest not empty")
            exts = parse_exts(body[1 + ctx_len:])
            self.check_exts("cr13", exts, set(range(0, 65536)), allowed=set(range(0, 65536)) - (KNOWN_EXT_TYPES - {0, 5, 13, 18, 27, 34, 47, 48, 50, 52}))
            ed = dict(exts or [])
            if 13 not in ed:
                self.problem("cr13", "no signature_algorithms")
            else:
                sa = u16list(ed[13])
                self.cr13_sa = [int.from_bytes(x, "big") for x in sa]
                if any(deprecated_pair(int.from_bytes(x, "big")) for x in sa):
                    self.problem("cr13", "deprecated MD5, SHA-224 or DSA pair in signature_algorithms")      # RFC 9846 4.3.3 (C49)
            if 49 in ed:
                self.problem("cr13", "post_handshake_auth from the server")
            if 48 in ed:
                f = ed[48]
                n = int.from_bytes(f[:2], "big"); q = f[2:2 + n]; oids = []
                while len(q) >= 1:
                    ol = q[0]; oids.append(bytes(q[1:1 + ol])); vl = int.from_bytes(q[1 + ol:3 + ol], "big")
                    if bytes(q[1:1 + ol]) == b"\x55\x1d\x25" and b"\x06\x04\x55\x1d\x25\x00" in bytes(q[3 + ol:3 + ol + vl]):
                        self.problem("cr13", "anyExtendedKeyUsage in oid_filters")      # RFC 9846 4.3.5
                    q = q[3 + ol + vl:]
                if len(set(oids)) != len(oids):
                    self.problem("cr13", "duplicate oid_filters")
            return
        if t == 11 and self.version == 13:
            self.audit_cert13(body, ci, offered)
            return
        if t == 15 and self.version == 13:
            self.cv_ctx = self.th()
            self.audit_cv13(body, ci)
            return
        if t == 20 and self.version == 13 and self.s_hs is not None and not self.server_finished_seen:
            if bytes(body) != self.finished_verify_data(self.s_hs):
                self.problem("fin13", "wrong verify_data")
            return
        if t == 4 and self.version != 13:
            self.nst12_seen = True
            if not getattr(self, "sh12_ticket", False):
                self.problem("nst12", "NewSessionTicket although the ServerHello had no session_ticket extension")
            return
        if t == 4 and self.version == 13:
            try:
                lifetime = int.from_bytes(body[:4], "big")
                if lifetime > 604800:
                    self.problem("nst13", "ticket_lifetime")
                age = body[4:8]
                if age in self.ticket_ages and not tolerated("ticket_age_add_reused"):  # [PFB-TLS-T3] see README.md
                    self.problem("nst13", "ticket_age_add reused")
                self.ticket_ages.append(age)
                nl = body[8]
                tl = int.from_bytes(body[9 + nl:11 + nl], "big")
                ex = parse_exts(body[11 + nl + tl:])
                # RFC 9846 4.3 Table 1: only early_data is defined for a NewSessionTicket (unknown types are ignored)
                self.check_exts("nst13", ex, set(range(0, 65536)), allowed=set(range(0, 65536)) - (KNOWN_EXT_TYPES - {42}))
            except Exception:
                pass
            return
        if self.version == 12 or (self.sh12info is not None):
            self.audit12(t, body, ci, offered)

    def audit_cert13(self, body, ci, offered):
        from cryptography import x509
        ctx_len = body[0]
        if ctx_len != 0:
            self.problem("cert13", "certificate_request_context")
        lst = body[1 + ctx_len:]
        n = int.from_bytes(lst[:3], "big")
        q = lst[3:3 + n]
        entries = []
        while len(q) >= 3:
            cl = int.from_bytes(q[:3], "big"); der = q[3:3 + cl]; q = q[3 + cl:]
            el = int.from_bytes(q[:2], "big"); exts = parse_exts(q[:2 + el]); q = q[2 + el:]
            entries.append((der, exts))
        if not entries:
            self.problem("cert13", "empty certificate_list"); return
        for der, exts in entries:
            self.check_exts("cert13", exts, offered, allowed={5, 18})
            for et, ed in exts or []:
                if et == 5 and not (len(ed) > 4 and ed[0] == 1 and int.from_bytes(ed[1:4], "big") == len(ed) - 4):
                    self.problem("cert13", "status_request is no CertificateStatus")
        self.load_chain([d for d, _ in entries])
        self.audit_x509(entries[0][0], ci, "cert13", 13)
        for der, _ in entries[1:]:
            self.audit_chain_sha1(der, ci, "cert13")

    def audit_x509(self, der, ci, tag, ver):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        try:
            cert = x509.load_der_x509_certificate(bytes(der))
        except Exception:
            self.problem(tag, "certificate is no X.509"); return
        self.leaf = cert
        if cert.version != x509.Version.v3:
            self.problem(tag, "certificate is not X.509v3")
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ku.digital_signature and not (ver == 12 and SUITES12.get(self.suite12 or 0, (0, 0, 0, ""))[3] == "ecdh"):      # a static ECDH certificate carries keyAgreement instead (RFC 8422 2.1)
                self.problem(tag, "digitalSignature not set")
        except x509.ExtensionNotFound:
            pass
        h = cert.signature_hash_algorithm
        if h is not None and h.name == "md5":
            self.problem(tag, "MD5 signature")
        if h is not None and h.name == "sha1" and cert.issuer != cert.subject and not any(s in SIG_SHA1 for s in (ci.get("sigalgs_cert") or ci["sigalgs"])):
            self.problem(tag, "SHA-1 signature not advertised")
        try:
            self.leaf_spki = spki_of(der)
        except Exception:
            self.leaf_spki = None
        try:
            self.leaf_kind = key_kind(cert.public_key())
        except Exception:
            self.leaf_kind = "rsa-pss" if self.leaf_spki and self.leaf_spki[0] == OID_PSS else "other"

    def leaf_pub(self):
        try:
            return self.leaf.public_key()
        except Exception:
            return None

    def load_chain(self, ders):
        from cryptography import x509
        out = []
        for der in ders:
            try:
                out.append(x509.load_der_x509_certificate(bytes(der)))
            except Exception:
                out.append(None)
        self.chain = out
        return out

    def chain_advertised(self, ci):
        """RFC 9846 4.5.2 exception: True when every certificate of the chain that is no trust anchor (self-signed) is signed with a scheme the ClientHello advertised."""
        adv = set(ci.get("sigalgs_cert") or ci["sigalgs"])
        for c in getattr(self, "chain", []):
            if c is None:
                return False
            if c.issuer != c.subject and not (cert_schemes(c) & adv):
                return False
        return True

    def audit_chain_sha1(self, der, ci, tag):
        from cryptography import x509
        try:
            cert = x509.load_der_x509_certificate(bytes(der))
        except Exception:
            return
        h = cert.signature_hash_algorithm
        if h is not None and h.name == "md5" and cert.issuer != cert.subject:
            self.problem(tag, "MD5 signature (chain)")      # RFC 9846 4.4.2.4 / 4.5.1.3: a certificate that needs an MD5 validation
        h = cert.signature_hash_algorithm
        if h is not None and h.name == "sha1" and cert.issuer != cert.subject and not any(s in SIG_SHA1 for s in (ci.get("sigalgs_cert") or ci["sigalgs"])):
            self.problem(tag, "SHA-1 signature not advertised (chain)")

    def audit_cv13(self, body, ci):
        scheme = int.from_bytes(body[:2], "big")
        sl = int.from_bytes(body[2:4], "big")
        sig = body[4:4 + sl]
        if ci["sigalgs"] and scheme not in ci["sigalgs"]:
            # RFC 9846 4.5.2 allows a scheme outside the offered list only when the server has no chain that an offered scheme could serve
            if self.leaf is not None and any(scheme_fits_key(x, self.leaf_kind) for x in ci["sigalgs"]) and self.chain_advertised(ci):
                self.problem("cv13", "algorithm not offered")
        if scheme in SIG_SHA1 or scheme >> 8 in (1, 3) or scheme & 0xff == 2:
            self.problem("cv13", "SHA-1, MD5, SHA-224 or DSA scheme")
        if self.leaf is None:
            return
        if scheme in (0x0809, 0x080a, 0x080b):
            # RFC 9846 4.3.3 (C45, C46): rsa_pss_pss_*: the certificate key uses the RSASSA-PSS OID; parameters of the key, when present, are those of the scheme
            hn = {0x0809: "sha256", 0x080a: "sha384", 0x080b: "sha512"}[scheme]
            sp = getattr(self, "leaf_spki", None)
            if sp is None or sp[0] != OID_PSS:
                self.problem("cv13", "rsa_pss_pss scheme with a certificate key that is not RSASSA-PSS")
            else:
                try:
                    pp = pss_params(sp[1])
                except Exception:
                    pp = None
                if pp is not None and pp != (hn, hn, HASH_LEN[hn]):
                    self.problem("cv13", "RSASSA-PSS parameters of the key differ from those of the scheme")
        if not scheme_fits_key(scheme, self.leaf_kind):
            self.problem("cv13", "algorithm does not fit the key")
        data = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + self.cv_ctx
        lp = self.leaf_pub()
        r = verify_signature(lp, scheme, bytes(sig), data) if lp is not None else None
        if r is False:
            self.problem("cv13", "signature does not verify")

    def audit12(self, t, body, ci, offered):
        sh = self.sh12info
        if t == 11:
            n = int.from_bytes(body[:3], "big")
            q = body[3:3 + n]
            if n == 0 or len(q) < 3:
                self.problem("cert12", "no certificate"); return
            cl = int.from_bytes(q[:3], "big")
            ders = []; qq = q
            while len(qq) >= 3:
                l_ = int.from_bytes(qq[:3], "big"); ders.append(bytes(qq[3:3 + l_])); qq = qq[3 + l_:]
            chain = self.load_chain(ders)
            self.audit_x509(q[3:3 + cl], ci, "cert12", 12)
            # RFC 5246 7.4.2 (C220): each certificate after the first directly certifies the one before it
            for a_, b_ in zip(chain, chain[1:]):
                if a_ is None or b_ is None:
                    self.problem("cert12", "certificate_list entry is no X.509"); break
                try:
                    a_.verify_directly_issued_by(b_)
                except Exception:
                    self.problem("cert12", "a certificate of the list does not directly certify the one before it"); break
            # RFC 5246 7.4.2 (C226): the certificates are signed with pairs of the client's signature_algorithms
            if ci["sigalgs"]:
                for c in chain:
                    if c is not None and not (cert_schemes(c) & set(ci["sigalgs"])) and not tolerated("cert_sig_pair_not_offered"):        # RFC 5246 7.4.2 has no exemption for self-signed certificates (C226 final decision)  # [PFB-TLS-T1] see README.md
                        self.problem("cert12", "certificate signed with a pair the client did not offer"); break
            suite = int.from_bytes(sh["suite"], "big") if sh else 0
            ecdsa = suite in (0xc02b, 0xc02c, 0xcca9, 0xc009, 0xc00a, 0xc023, 0xc024, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af)
            if self.leaf is not None:
                if SUITES12.get(suite, (0, 0, 0, ""))[3] == "ecdh" and not self.leaf_kind.startswith("ec:"):
                    self.problem("cert12", "static ECDH suite without an EC key")
                if ecdsa and not (self.leaf_kind.startswith("ec:") or self.leaf_kind in ("ed25519", "ed448")):
                    self.problem("cert12", "ECDSA suite without an EC key")
                if not ecdsa and suite and self.leaf_kind != "rsa" and suite in (0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0xc027, 0xc028):
                    self.problem("cert12", "RSA suite without an RSA key")
                if self.leaf_kind.startswith("ec:") and getattr(self, "leaf_spki", None):
                    # RFC 5246 7.4.2 (C225): the point format of the key is one the client supports (uncompressed unless ec_point_formats says otherwise)
                    fb = self.leaf_spki[2][:1]
                    fm = ci.get("ecpf")
                    okf = {4} if fm is None or 0 in fm else set()
                    if fm and (1 in fm or 2 in fm):
                        okf |= {2, 3}
                    if fb and fb[0] not in okf:
                        self.problem("cert12", "EC point format of the certificate key not offered")
                if self.leaf_kind.startswith("ec:"):
                    cur = self.leaf_kind[3:]
                    if ci["groups"] and cur not in [GROUP_CURVE.get(int.from_bytes(g, "big")) for g in ci["groups"]]:      # RFC 8422 5.1.1: without supported_groups the server may use any curve
                        self.problem("cert12", "curve of the certificate not offered")
        elif t == 12 and body and body[0] == 3 and sh is not None and int.from_bytes(sh["suite"], "big") in ECDHE12_CODES:
            g = body[1:3]
            pl = body[3]
            point = bytes(body[4:4 + pl])
            q = 4 + pl
            scheme = int.from_bytes(body[q:q + 2], "big")
            sl = int.from_bytes(body[q + 2:q + 4], "big")
            sig = body[q + 4:q + 4 + sl]
            if g not in ci["groups"] and any(int.from_bytes(x, "big") in GROUP_CURVE or int.from_bytes(x, "big") in (0x1d, 0x1e) for x in ci["groups"]):
                self.problem("ske12", "curve not offered")
            if ci["sigalgs"] and scheme not in ci["sigalgs"]:
                self.problem("ske12", "signature algorithm not offered (0x%04x of %s)" % (scheme, [hex(x) for x in ci["sigalgs"]]))
            if (scheme >> 8 in (1, 2) or scheme & 0xff == 2) and not (scheme in (0x0201, 0x0203) and tolerated("ske_sha1_signature")):  # [PFB-TLS-T2] see README.md
                # RFC 9155 4: a ServerKeyExchange never uses MD5 or SHA-1, whatever the client offered
                self.problem("ske12", "the signature uses MD5 or SHA-1 (0x%04x)" % scheme)
            gi = int.from_bytes(g, "big")
            if gi in GROUP_CURVE:
                try:
                    ec.EllipticCurvePublicKey.from_encoded_point({0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[gi], point)
                except Exception:
                    self.problem("ske12", "invalid EC point")
            if self.leaf is not None:
                if not scheme_fits_key(scheme, self.leaf_kind, True):
                    self.problem("ske12", "signature algorithm does not fit the certificate key")
                data = self.crandom + self.srandom + bytes(body[:4 + pl])
                lp = self.leaf_pub()
                r = verify_signature(lp, scheme, bytes(sig), data) if lp is not None else None
                if r is False:
                    self.problem("ske12", "signature does not verify")
        elif t == 12 and sh is not None and SUITES12.get(int.from_bytes(sh["suite"], "big"), (0, 0, 0, ""))[3] in ("psk", "ecdhe_psk"):
            # RFC 4279 2 / RFC 5489 2: psk_identity_hint, then (ECDHE_PSK) the named curve and the ECPoint, without a signature; the curve is one the client offered
            try:
                q = 2 + int.from_bytes(body[0:2], "big")
                if SUITES12[int.from_bytes(sh["suite"], "big")][3] == "psk":
                    if q != len(body):
                        self.problem("ske12", "PSK ServerKeyExchange is more than the identity hint")
                else:
                    if body[q] != 3:
                        self.problem("ske12", "ECDHE_PSK ServerKeyExchange without a named curve")
                    g = body[q + 1:q + 3]
                    pl = body[q + 3]
                    point = bytes(body[q + 4:q + 4 + pl])
                    if q + 4 + pl != len(body):
                        self.problem("ske12", "ECDHE_PSK ServerKeyExchange has a signature or trailing data")
                    if g not in ci["groups"] and any(int.from_bytes(x, "big") in GROUP_CURVE or int.from_bytes(x, "big") in (0x1d, 0x1e) for x in ci["groups"]):
                        self.problem("ske12", "curve not offered")
                    gi = int.from_bytes(g, "big")
                    if gi in GROUP_CURVE:
                        try:
                            ec.EllipticCurvePublicKey.from_encoded_point({0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[gi], point)
                        except Exception:
                            self.problem("ske12", "invalid EC point")
            except Exception:
                self.problem("ske12", "malformed PSK ServerKeyExchange")
        elif t == 12 and body and body[0] != 3 and sh is not None and int.from_bytes(sh["suite"], "big") not in ECDHE12_CODES:
            # DHE ServerKeyExchange (RFC 5246 7.4.3): dh_p, dh_g, dh_Ys, then the signature algorithm (C227, C228)
            try:
                q = 0
                for _ in range(3):
                    q += 2 + int.from_bytes(body[q:q + 2], "big")
                scheme = int.from_bytes(body[q:q + 2], "big")
            except Exception:
                return
            if ci["sigalgs"] and scheme not in ci["sigalgs"]:
                self.problem("ske12", "signature algorithm not offered (0x%04x)" % scheme)
            if (scheme >> 8 in (1, 2) or scheme & 0xff == 2) and not (scheme in (0x0201, 0x0203) and tolerated("ske_sha1_signature")):  # [PFB-TLS-T2] see README.md
                self.problem("ske12", "the signature uses MD5 or SHA-1 (0x%04x)" % scheme)
            if self.leaf is not None and not scheme_fits_key(scheme, self.leaf_kind, True):
                self.problem("ske12", "signature algorithm does not fit the certificate key")
        elif t == 13:
            # RFC 5246 7.4.4 CertificateRequest: certificate_types, supported_signature_algorithms (RFC 9846 4.3.3, C49: no MD5, SHA-224 or DSA pair)
            try:
                n = body[0]; types = list(body[1:1 + n]); q = 1 + n
                l_ = int.from_bytes(body[q:q + 2], "big")
                sa = [int.from_bytes(body[q + 2 + i:q + 4 + i], "big") for i in range(0, l_, 2)]
            except Exception:
                return
            self.cr12 = (types, sa)
            if any(deprecated_pair(x) for x in sa):
                self.problem("cr12", "deprecated MD5, SHA-224 or DSA pair in supported_signature_algorithms")
        elif t == 22:
            # RFC 6066 8: a CertificateStatus follows the Certificate only when the server's hello carries status_request (offered by the client)
            if sh is None or 5 not in dict(sh["exts"] or []) or 5 not in offered:
                self.problem("cs12", "CertificateStatus without a negotiated status_request")
            if len(body) < 4 or body[0] != 1 or int.from_bytes(body[1:4], "big") != len(body) - 4 or len(body) == 4:
                self.problem("cs12", "CertificateStatus is no ocsp OCSPResponse")
        elif t == 20 and self.master is not None and self.rd12 is not None and body:
            exp = prf12(self.hash, self.master, b"server finished", hashlib.new(self.hash, self.transcript).digest(), 12)
            if bytes(body) != exp:
                self.problem("fin12", "wrong verify_data")
            try:
                _dbg("fin12 suite %04x verify_data %s" % (self.suite12 or 0, "OK" if bytes(body) == exp else "WRONG"))
            except NameError:
                pass

    for f in (problem, ok, check_exts, offered, audit, _audit, audit_cert13, audit_x509, leaf_pub, load_chain, chain_advertised, audit_chain_sha1, audit_cv13, audit12):
        setattr(cls, f.__name__, f)
    return cls

_audit_mixin(T13)


STATE = T13(_KEYS)
if os.environ.get("TLS_TEST_CH1"):                      # offline tests only: pretend this ClientHello was sent
    STATE.on_sent(open(os.environ["TLS_TEST_CH1"], "rb").read())
    STATE.hrr_group = bytes.fromhex(os.environ.get("TLS_TEST_HRR_GROUP", "0019"))

def finished_verify_data():
    return STATE.client_finished()
def finished_verify_data_cert():
    return STATE.client_finished_after_empty_cert()
def protect(inner):
    return STATE.protect(bytes(inner))
def finished_verify_12():
    return STATE.finished_verify_12()
def bad_finished_verify_data():
    """A Finished verify_data that is wrong in its first byte (RFC 9846 4.4.4, RFC 5246 7.4.9)."""
    v = bytearray(STATE.client_finished())
    v[0] ^= 0x01
    return bytes(v)
def bad_finished_verify_12():
    v = bytearray(STATE.finished_verify_12())
    v[0] ^= 0x01
    return bytes(v)
def client_verify_data_12():
    return STATE.client_vd if len(STATE.client_vd) == 12 else bytes(12)
def session_id_12():
    return STATE.session_id32()
def session_suite_12():
    return STATE.session_suite()
def session_is_ecdhe_12(a=None):
    return STATE.suite12 in ECDHE12_CODES and STATE.version == 12
def sh12_has_extensions(a=None):
    return STATE.sh12_extended()
def deprecated_kx_selected(a):  # [PFB-TLS-T5] see README.md
    """Tolerated: the first TLS 1.2 ServerHello of the reply `a` selected a suite that is no ECDHE suite (the FFDHE or RSA suite of the request); read from the tree. Never raises."""  # [PFB-TLS-T5] see README.md
    try:  # [PFB-TLS-T5] see README.md
        cs = list(a.find_subtrees("<cipher_suite_12_other_plain>"))  # [PFB-TLS-T5] see README.md
        return tolerated("deprecated_kx_selected") and bool(cs) and int.from_bytes(bytes(cs[0])[:2], "big") not in ECDHE12_CODES  # [PFB-TLS-T5] see README.md
    except Exception:  # [PFB-TLS-T5] see README.md
        return False  # [PFB-TLS-T5] see README.md
def protect12_hs(inner):
    return STATE.protect12(22, bytes(inner))
def protect12_ccs(inner):
    return STATE.protect12(20, bytes(inner))
def protect12_alert(inner):
    return STATE.protect12(21, bytes(inner))
def protect12_app(inner):
    return STATE.protect12(23, bytes(inner))
def protect12_app_badpad(inner):
    return STATE.protect12(23, bytes(inner), "badpad")
def protect12_app_badlen(inner):
    return STATE.protect12(23, bytes(inner), "badlen")
def protect12_app_badmac(inner):
    return STATE.protect12(23, bytes(inner), "badmac")

def gen_ecdh_point():
    """The client's ECDH public value for the group of the ServerKeyExchange (RFC 8422 5.7)."""
    group = STATE.ecdh_group()
    return gen_ec_share(group)

def gen_p256_bad_point():
    """RFC 9846 4.3.8.2: an uncompressed point that is not on secp256r1: (x0, 0), the point of order 2 of the curve y^2 = x^3 - 3x + b' with b' chosen for it.
    A server that does not validate and has an odd private key computes the shared secret x0, which the layer knows."""
    x0 = random.getrandbits(255) % (2**256 - 2**224 + 2**192 + 2**96 - 1)
    pub = b"\x04" + x0.to_bytes(32, "big") + bytes(32)
    _KEYS[(0x0017, pub)] = ("fixed", x0.to_bytes(32, "big"))
    return pub

def gen_ecdh_point_bad():
    """RFC 8422 5.11 (C334): an ECPoint of a NIST curve that does not satisfy the curve equation (the y coordinate of a valid point is changed); the private key of the valid point is kept for the key schedule."""
    group = STATE.ecdh_group()
    pub = gen_ec_share(group)
    if group in (0x0017, 0x0018, 0x0019):
        bad = pub[:-1] + bytes([pub[-1] ^ 1])
        _KEYS[(group, bad)] = _KEYS[(group, pub)]
        return bad
    return pub

def gen_dh_yc():
    """The client's DH public value Yc = g^x mod p for the parameters of the ServerKeyExchange (RFC 5246 7.4.7.2)."""
    if not (STATE.ske and STATE.ske[0] == "dhe"):
        return os.urandom(8)
    p, g = STATE.ske[1], STATE.ske[2]
    x = random.getrandbits(256) | 1
    pub = pow(g, x, p).to_bytes((p.bit_length() + 7) // 8, "big")
    _KEYS[("dh", pub)] = (p, x)
    return pub

def gen_other_kx_value():
    """The value of the ClientKeyExchange of a DHE (RFC 5246 7.4.7.2: Yc) or static RSA (7.4.7.1: EncryptedPreMasterSecret) suite."""
    suite = SUITES12.get(STATE.suite12 or 0)
    return gen_dh_yc() if suite and suite[3] == "dhe" else gen_rsa_epms()

def gen_rsa_epms():
    """EncryptedPreMasterSecret (RFC 5246 7.4.7.1): version 0x0303 and 46 random bytes under the server's RSA key."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import padding
    pms = b"\x03\x03" + os.urandom(46)
    try:
        key = x509.load_der_x509_certificate(bytes(STATE.server_cert)).public_key()
        epms = key.encrypt(pms, padding.PKCS1v15())
    except Exception:
        return os.urandom(256)
    _KEYS[("rsa", epms)] = pms
    return epms

_DEBUG_ON = bool(os.environ.get("TLS_DEBUG_ON"))   # a stat() per call is very slow here and generators run thousands of times

def _dbg(msg):
    if _DEBUG_ON:
        import time as _t
        open(os.environ.get("TLS_DEBUG") or "/work/scratch/tls_debug.log", "a").write("%.2f %s\n" % (_t.time() % 1000, msg))

_log = _dbg

def unprotect(fragment):
    r = STATE.unprotect(bytes(fragment))
    _dbg("unprotect %d bytes -> %d bytes %s events=%r" % (len(bytes(fragment)), len(r), r.hex(), STATE.events[-3:]))
    return r

def _listen_with_reset_as_close(impl):
    """The receive loop of the network party, except that a connection reset by the server (the server closes with unread
    data) is a close of the connection like any other."""
    import select, socket
    impl._wait_accept()
    if not impl._running or impl._connection is None:
        return
    while impl._running:
        try:
            rlist, _, _ = select.select([impl._connection], [], [], 0.01)
            if rlist and impl._running:
                try:
                    data = impl._connection.recv(impl._buffer_size)
                except (ConnectionResetError, BrokenPipeError):
                    data = b""
                if len(data) == 0 and impl._running:
                    impl._party_instance.receive(None, None)
                    impl._running = False
                    try:
                        impl._connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    continue
                impl._party_instance.receive(data, None)
        except Exception:
            impl._running = False
            break

class ClientNetworkParty(NetworkParty):
    """Fandango's side of the connection. It sends every message the grammar derives unchanged and observes what is sent
    and received; the close of the connection is delivered as a message of its own (CLOSE_MARKER)."""
    def start(self):
        import types
        global STATE
        STATE = T13(_KEYS)
        self.protocol_impl._listen = types.MethodType(_listen_with_reset_as_close, self.protocol_impl)
        super().start()

    def send(self, message, recipient):
        data = message.to_bytes() if hasattr(message, "to_bytes") else bytes(message)
        STATE.on_sent(data)
        _dbg("sent %d bytes; events %r" % (len(data), STATE.events[-3:]))
        super().send(message, recipient)

    def receive(self, message, sender):
        if message is None:
            super().receive(CLOSE_MARKER, sender)
            return
        STATE.on_received(message)
        _dbg("recv %d bytes; rd.seq=%s events %r" % (len(message), STATE.rd.seq, STATE.events[-3:]))
        super().receive(message, sender)

# ======================================================================================================================
# SESSIONS: states and exchanges.  One nonterminal per state, one alternative per transition.
# ======================================================================================================================
<start> ::= <state_start>

# ---- START (RFC 9846 A.1/A.2, RFC 5246 7.3): the client sends the ClientHello; the reply class selects the next state.
<state_start> ::= (<ex_client_hello> | <ex_client_hello_13offer> | <ex_client_hello_split> | <ex_client_hello_ticket> | <ex_client_hello_sv12> | <ex_client_hello_psk> | <ex_bad_client_hello>)   # valid ClientHellos weigh two times the invalid ones
# a ClientHello that offers TLS 1.2 only (the ECC offer, with or without the SCSV): every reply (a TLS 1.2 flight whose random may carry a downgrade sentinel, RFC 9846 4.2.3, a TLS 1.3 reply, an alert)
<ex_client_hello> ::= <req_client_hello_12> (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort>        # RFC 5246 7.3 full handshake, RFC 8422 2  # [PFB-TLS-T12] see README.md
                    | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr>                       # RFC 5246 7.4.4, 7.4.6: the server asks for a client certificate
                    | <rep_other_12>                             # key exchanges the layer beneath the grammar does not derive keys for
                    | <rep_hello_13>                                                     # RFC 9846 2, 4.1.3
                    | <rep_error>                                                        # RFC 5246 7.2.2, RFC 9846 6.2
                    | <rep_hrr> <state_hrr>                                              # RFC 9846 4.1.4
                    | <rep_hrr_cookie> <state_hrr_cookie>                                # RFC 9846 4.1.4, 4.2.2: the second ClientHello echoes the cookie
                    | <rep_hrr_cookie_only> <state_hrr_cookie_only>)                     # RFC 9846 4.2.2: cookie without key_share: the shares stay
# a ClientHello that offers TLS 1.3 (supported_versions 0x0304): a TLS 1.3 client MUST abort with illegal_parameter when the TLS 1.2 ServerHello random ends in a downgrade sentinel (RFC 9846 4.2.3, C23, F28)
<ex_client_hello_13offer> ::= <req_client_hello_13> (<rep_flight_12_ecdhe_ns> <state_12_ecdhe>
                    | <rep_flight_12_ecdhe_cr_ns> <state_12_ecdhe_cr>
                    | <rep_other_12_ns>
                    | <rep_flight_12_downgrade> <req_downgrade_abort> <rep_closing>
                    | <rep_hello_13>
                    | <rep_error>
                    | <rep_hrr> <state_hrr>
                    | <rep_hrr_cookie> <state_hrr_cookie>
                    | <rep_hrr_cookie_only> <state_hrr_cookie_only>)
<req_downgrade_abort> ::= <Client:alert_illegal_parameter>
<alert_illegal_parameter> ::= <sent_rec_hdr_alert> <alert_level_fatal> <alert_desc_illegal_parameter>
<req_client_hello_13> ::= <Client:client_hello_record>                                    # the ClientHello of a TLS 1.3 offer
<req_client_hello_12> ::= (<Client:client_hello_record_12> | <Client:client_hello_record_12_scsv>)   # the ClientHello of a TLS 1.2 offer, with or without the SCSV
<req_client_hello> ::= (<req_client_hello_13> | <req_client_hello_12>)
# RFC 9846 5.1 (F15): a handshake message fragmented across consecutive handshake records: the ClientHello in two records (the fragment boundary lies inside the message)
<ex_client_hello_split> ::= <req_client_hello_split> <rep_any_hello_13>
<req_client_hello_split> ::= <Client:client_hello_split_record>
<client_hello_split_record> ::= <ch_split_rec1> <ch_split_rec2>
<ch_split_rec1> ::= <sent_rec_hdr_hs> <ht_client_hello> <hs_len_split> <chs_part1>
<ch_split_rec2> ::= <sent_rec_hdr_hs> <chs_part2>
<chs_part1> ::= <ch_legacy_version> <random32> <session_id_13>
<chs_part2> ::= <ch_suites_mti> <ch_compression_null> <ch_extensions_mti>
<hs_len_split> ::= b'\x00' <byte>{2}
# RFC 5077 3.2, 3.4 (F102): the use of a ticket (a non-empty SessionTicket extension, here a ticket of an earlier session that the server cannot recognize, with a session ID) is an alternative of its own;
# the refusal the spec defines is a full handshake (with or without a new ticket), an alert or the close
<ex_client_hello_ticket> ::= <req_client_hello_ticket> <rep_any_hello_12>
<req_client_hello_ticket> ::= <Client:client_hello_record_12_ticket>
<client_hello_record_12_ticket> ::= <sent_rec_hdr_hs> <hs_client_hello_12_ticket>
<hs_client_hello_12_ticket> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_scsv> <ch_compression_methods> <ch_extensions_12_ticket>
<ch_extensions_12_ticket> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_extended_master_secret> <ch_ext_session_ticket_data>
<ch_ext_session_ticket_data> ::= <et_session_ticket> <ext_len> <ticket_data_sent>
<ticket_data_sent> ::= rb'[\x00-\xff]{16,96}'
# RFC 9846 4.2.1 (F29): a supported_versions extension without 0x0304 (TLS 1.2 only, or with unknown versions): the server MUST negotiate from the extension alone and MUST NOT select TLS 1.3: only a TLS 1.2 flight or an error
<ex_client_hello_sv12> ::= <req_client_hello_sv12> <rep_not_selected_12>
# RFC 4279 2, RFC 5489 2: a TLS 1.2 ClientHello that offers pre-shared-key suites only (PSK and ECDHE_PSK); the servers are configured with the PSK of TLS_PSK. A server without the suites answers with an alert.
<ex_client_hello_psk> ::= <req_client_hello_psk> <rep_hello_psk>
<req_client_hello_psk> ::= (<Client:client_hello_record_psk> | <Client:client_hello_record_psk_scsv>)
<rep_hello_psk> ::= (<rep_flight_12_psk> <state_12_psk> | <rep_flight_12_ecdhe_psk> <state_12_ecdhe_psk> | <rep_error>)
<req_client_hello_sv12> ::= <Client:client_hello_record_12_sv>
<client_hello_record_12_sv> ::= <sent_rec_hdr_hs> <hs_client_hello_12_sv>
<hs_client_hello_12_sv> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_scsv> <ch_compression_methods> <ch_extensions_12_sv>
<ch_extensions_12_sv> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_extended_master_secret> <ch_ext_supported_versions_no13>
<ch_ext_supported_versions_no13> ::= <et_supported_versions> <ext_len> <sv_list_no13>
<sv_list_no13> ::= <vlen8> <ver_tls12> | <vlen8> <ver_tls12> <ver_tls11> | <vlen8> <ver_unknown_sv> <ver_tls12>

# ---- ClientHellos that break one mandatory requirement each (each with a nonterminal of its own); the receiver must reject them
# with an alert (RFC 9846 4.2, 4.2.2, 4.2.11, 9.2, 6.2) or, for the first, with a protocol_version alert.
<ex_bad_client_hello> ::= (<req_bad_ch_legacy_version> <rep_any_old>          # RFC 9846 4.2.2: a TLS 1.3 server MUST abort with protocol_version; nothing earlier in the session shows that the server implements TLS 1.3 (final decision on C7): every reply is accepted
                         | <req_bad_ch_compression> (<rep_alert_illegal_parameter> | <rep_alert_other_description>)                # RFC 9846 4.2.2: MUST abort with illegal_parameter  # [PFB-TLS-T6] see README.md
                         | <req_bad_ch_no_signature_algorithms> <rep_any_overflow>    # RFC 9846 4.2.3: a TLS 1.3 server MUST abort with missing_extension; nothing earlier in the session shows that the server implements TLS 1.3 (C167/C171 final decision): every reply is accepted
                         | <req_bad_ch_no_supported_groups> <rep_any_overflow>        # RFC 9846 9.2: MUST abort with missing_extension
                         | <req_bad_ch_duplicate_extension> <rep_any_hello_13>                  # RFC 9846 4.3: no reaction is mandatory
                         | <req_bad_ch_key_share_group> <rep_any_hello_13>                      # RFC 9846 4.3.8: no reaction is mandatory
                         | <req_bad_ch_ffdhe_suites> (<rep_not_selected_12> | <rep_deprecated_kx_12>)                      # RFC 10015 3: servers MUST NOT select FFDHE suites  # [PFB-TLS-T5] see README.md
                         | <req_bad_ch_rsa_suites> (<rep_not_selected_12> | <rep_deprecated_kx_12>)                        # RFC 10015 4: servers MUST NOT select RSA suites  # [PFB-TLS-T5] see README.md
                         | <req_bad_ch_sha1_signature_algorithms> <rep_any_hello_12>
                         | <req_bad_ch_psk_not_last> <rep_any_overflow>          # RFC 9846 4.3.11: servers MUST fail the handshake with illegal_parameter
                         | <req_bad_ch_ec_point_formats> (<rep_alert_illegal_parameter_ecpf> | <rep_ecpf_accepted>)  # [PFB-TLS-T8] see README.md
                         | <req_bad_ch_mfl> <rep_any_hello_12>                                  # RFC 6066 4: a max_fragment_length value other than 1..4: the server MUST abort with illegal_parameter, but nothing earlier in the session shows that the server handles the extension (a normal ServerHello without the extension is a valid answer of a server that does not implement it): every reply is accepted
                         | <req_bad_ch_12_trailing> <rep_alert_decode_error_trailing>           # RFC 5246 7.4.1.2: the server MUST send a fatal decode_error
                         | <req_bad_ch_no_key_share> <rep_any_overflow>              # RFC 9846 9.2: supported_groups without key_share: MUST abort with missing_extension
                         | <req_bad_ch_ssl3_version> (<rep_alert_protocol_version> | <rep_alert_other_description>)               # RFC 7568 3: a hello with version {03,00}: the receiver responds with protocol_version  # [PFB-TLS-T6] see README.md
                         | <req_bad_ch_ecdh_static> <rep_any_hello_12>                          # RFC 10015 2: clients SHOULD NOT offer and servers SHOULD NOT select the static ECDH suites: no reaction is mandatory
                         | <req_bad_ch_psk_null> <rep_error>                                    # RFC 9846 E.5 (F123): ciphers below 112 bits (the NULL PSK suites of RFC 4785, 5487, 8442) MUST NOT be offered or negotiated: a server that selects one breaks the rule (the suite is no ServerHello alternative)
                         | <req_bad_ch_rc4_suites> <rep_not_selected_12>                        # RFC 7465 2: servers MUST NOT select RC4 suites
                         | <req_bad_ch_12_any> <rep_any_hello_12>                               # TLS 1.2 ClientHellos that break one requirement, no reaction is mandatory
                         | <req_bad_ch_13_any> <rep_any_hello_13>                               # TLS 1.3 ClientHellos that break one requirement, no reaction is mandatory
                         | <req_bad_ch_zero_x25519> <rep_error>                                 # RFC 9846 7.4.2: an all-zero shared secret: abort
                         | <req_bad_ch_psk_no_modes> (<rep_error> | <rep_psk_no_modes_accepted>)                                # RFC 9846 4.2.9: pre_shared_key without psk_key_exchange_modes: servers MUST abort  # [PFB-TLS-T7] see README.md
                         | <req_bad_record_overflow> <rep_any_overflow>
                         | <req_bad_empty_hs_record> (<req_client_hello> <rep_any_overflow> | <rep_error>)                       # RFC 9846 5.1: zero-length Handshake fragments MUST NOT be sent: a zero-length record, then a ClientHello
                         | <req_bad_record_overflow_17500> <rep_any_overflow>                 # RFC 9846 5.1 / RFC 5246 6.2.1: a TLSPlaintext fragment longer than 2^14 (and than 2^14 + 1024)
                         | <req_bad_record_overflow_18433> <rep_any_overflow>                 # RFC 5246 6.2.3: no record is longer than 2^14 + 2048 = 18432 bytes
                         | <req_bad_ch_trailing_sv_13> (<rep_alert_decode_error_trailing> | <rep_alert_other_description>)      # RFC 9846 4.2.1 / 6.2: a supported_versions extension_data longer than its vector: decode_error  # [PFB-TLS-T6] see README.md
                         | <req_bad_ch_ffdhe_share_13> <rep_any_hello_13>                     # RFC 9846 4.2.8.1 / 7.4.1: an FFDHE share whose value is 1 or not below p
                         | <req_bad_ch_static_dh> <rep_not_selected_12>                      # RFC 10015 2: servers MUST NOT select non-ephemeral FFDH suites (DH_DSS, DH_RSA)
                         | <req_bad_ch_alpn_unknown> <rep_any_hello_12>                          # RFC 7301 3.2: the no_application_protocol alert is mandatory only for a server that does ALPN selection; nothing earlier shows that: every reply is accepted
                         | <req_bad_ch_12_no_reneg> <rep_any_hello_12>                         # RFC 5746 3.4: neither renegotiation_info nor the SCSV in the initial ClientHello
                         | <req_bad_ch_12_no_ems> <rep_any_hello_12>                          # RFC 7627 5.2: no extended_master_secret in the ClientHello of a client that implements it
                         | <req_bad_ch_init_reneg_nonempty> <rep_any_hello_12>             # RFC 5746 3.2, 3.6 (C279, C287): the initial ClientHello carries renegotiation_info with a non-empty renegotiated_connection: a server that does not implement RFC 5746 may ignore it: every reply is accepted
                         | <req_bad_ch_old_version_sigalgs> <rep_old_hello_12>              # RFC 5246 7.4.1.4.1 (C216): signature_algorithms only when TLS 1.2 is offered: no reaction is mandatory
                         | <req_bad_ch_gcm_old_version> <rep_error>                         # RFC 5288 3 (F125): GCM suites MUST NOT be offered without TLS 1.2: a server selects none
                         | <req_bad_ch_below_ssl3> (<rep_error> | <rep_alert_below_ssl3>)                              # RFC 6176 3 (C355): a client_version below {03,00}: the server MUST NOT negotiate it: it aborts  # [PFB-TLS-T9] see README.md
                         | <req_bad_ssl2_hello> <rep_any_hello_12>                          # RFC 6176 3 (C355, F92): an SSL 2.0 format CLIENT-HELLO: a server MAY accept it, but never answers with an SSL 2.0 SERVER-HELLO
                         | <req_bad_ch_oid_filters> <rep_any_hello_13>                      # RFC 9846 4.2 (C33): an extension Table 1 does not allow in ClientHello (oid_filters): only a receiver that recognizes it must abort
                         | <req_split_interleaved_hs> <rep_split_interleaved_hs>                     # RFC 9846 5.1 (C139): the fragments of one handshake message occupy consecutive records: a change_cipher_spec record between them
                         | <req_bad_ch_unknown_sni> <rep_unknown_sni_12>)               # RFC 9846 5.1: the receiver MUST terminate the connection with record_overflow    # RFC 8422 5.1.2: the server MUST abort with illegal_parameter           # RFC 9155 2: no reaction is mandatory
# the three records are one message (one TCP send): a server that closes after the change_cipher_spec record would otherwise be heard in the middle of the request; the spec makes no reaction mandatory: every reply or silence
<req_split_interleaved_hs> ::= <TimerControl:app_timer_start> <Client:hs_split_interleaved_record>
<rep_split_interleaved_hs> ::= (<rep_any_overflow> | <TimerEvent:app_timer_expired>)
<hs_split_interleaved_record> ::= <hs_header_part_record> <client_ccs_record> <hs_rest_part_record>
<hs_header_part_record> ::= <ct_handshake> <ver_tls12> b'\x00\x04' <ht_client_hello> <hs_len_total>
<hs_rest_part_record> ::= <ct_handshake> <ver_tls12> b'\x00\x20' rb'[\x00-\xff]{32}'
<req_bad_ch_init_reneg_nonempty> ::= <Client:bad_ch_init_reneg_nonempty_record>
<bad_ch_init_reneg_nonempty_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_init_reneg_nonempty>
<hs_bad_ch_init_reneg_nonempty> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_init_reneg_wrong>
<ch_extensions_12_init_reneg_wrong> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info_wrong>
<req_bad_ch_old_version_sigalgs> ::= <Client:bad_ch_old_version_sigalgs_record>
<bad_ch_old_version_sigalgs_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_old_version_sigalgs>
<hs_bad_ch_old_version_sigalgs> ::= <ht_client_hello> <hs_len> <ver_tls11> <random32> <session_id> <ch_suites_12_cbc_mti> <ch_compression_null> <ch_extensions_12_mti>
<ch_suites_12_cbc_mti> ::= <vlen16> <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA> <cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA>
<req_bad_ch_gcm_old_version> ::= <Client:bad_ch_gcm_old_version_record>
<bad_ch_gcm_old_version_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_gcm_old_version>
<hs_bad_ch_gcm_old_version> ::= <ht_client_hello> <hs_len> <ver_tls11> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_no_sigalgs>
<req_bad_ch_below_ssl3> ::= <Client:bad_ch_below_ssl3_record>
<bad_ch_below_ssl3_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_below_ssl3>
<hs_bad_ch_below_ssl3> ::= <ht_client_hello> <hs_len> <ver_ssl2> <random32> <session_id> <ch_suites_12_cbc_mti> <ch_compression_null> <ch_exts_12_no_sigalgs>
<ver_ssl2> ::= b'\x02\x00'
# RFC 5246 E.2: the SSL 2.0 compatible CLIENT-HELLO (msg_length with the high bit set, msg_type 1, version, cipher_spec_length, session_id_length, challenge_length, V2CipherSpecs, challenge)
<req_bad_ssl2_hello> ::= <Client:bad_ssl2_hello>
<bad_ssl2_hello> ::= b'\x80\x1c\x01' <ver_tls12> b'\x00\x03\x00\x00\x00\x10' <ssl2_cipher_spec> rb'[\x00-\xff]{16}'
<ssl2_cipher_spec> ::= b'\x00\xc0\x2f' | b'\x00\xc0\x2b'
# RFC 9846 4.2 Table 1 (C33): oid_filters (type 48) is allowed in CertificateRequest only
<req_bad_ch_oid_filters> ::= <Client:bad_ch_oid_filters_record>
<bad_ch_oid_filters_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_oid_filters>
<hs_bad_ch_oid_filters> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_oid_filters_13>
<ch_exts_oid_filters_13> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256> <ch_ext_oid_filters>
<ch_ext_oid_filters> ::= <et_oid_filters> <ext_len> <oid_filters_list>
<et_oid_filters> ::= b'\x00\x30'
<oid_filters_list> ::= <vlen16> <oid_filter>
<oid_filter> ::= <oid_filter_oid> <oid_filter_values>
<oid_filter_oid> ::= <vlen8> b'\x55\x1d\x25'
<oid_filter_values> ::= <vlen16>
<req_bad_ch_legacy_version> ::= <Client:bad_ch_legacy_version_record>
<req_bad_ch_compression> ::= <Client:bad_ch_compression_record>
<req_bad_ch_no_signature_algorithms> ::= <Client:bad_ch_no_signature_algorithms_record>
<req_bad_ch_no_supported_groups> ::= <Client:bad_ch_no_supported_groups_record>
<req_bad_ch_duplicate_extension> ::= <Client:bad_ch_duplicate_extension_record>
<req_bad_ch_key_share_group> ::= <Client:bad_ch_key_share_group_record>
<req_bad_ch_ecdh_static> ::= <Client:bad_ch_ecdh_static_record>
<bad_ch_ecdh_static_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_ecdh_static>
<hs_bad_ch_ecdh_static> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_ecdh> <ch_compression_methods> <ch_extensions_12_ecc>
<ch_suites_12_ecdh> ::= <vlen16> <cipher_suite_12_ecdh>{1,4} | <vlen16> <cipher_suite_12_ecdh>{1,3} <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256>
<cipher_suite_12_ecdh> ::= <cs_TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_ECDH_RSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDH_RSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384>
<cs_TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA> ::= b'\xc0\x04'
<cs_TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA> ::= b'\xc0\x05'
<cs_TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256> ::= b'\xc0\x25'
<cs_TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384> ::= b'\xc0\x26'
<cs_TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256> ::= b'\xc0\x2d'
<cs_TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384> ::= b'\xc0\x2e'
<cs_TLS_ECDH_RSA_WITH_AES_128_CBC_SHA> ::= b'\xc0\x0e'
<cs_TLS_ECDH_RSA_WITH_AES_256_CBC_SHA> ::= b'\xc0\x0f'
<cs_TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256> ::= b'\xc0\x29'
<cs_TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384> ::= b'\xc0\x2a'
<cs_TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256> ::= b'\xc0\x31'
<cs_TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384> ::= b'\xc0\x32'
<req_bad_ch_psk_null> ::= <Client:bad_ch_psk_null_record>
<bad_ch_psk_null_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_psk_null>
<hs_bad_ch_psk_null> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_psk_null> <ch_compression_methods> <ch_extensions_psk>
<ch_suites_psk_null> ::= <vlen16> <cipher_suite_psk_null>{1,3}
<cipher_suite_psk_null> ::= b'\x00\x2c' | b'\x00\x2d' | b'\x00\x2e' | b'\x00\xb0' | b'\x00\xb1' | b'\x00\xb4' | b'\x00\xb5' | b'\x00\xb8' | b'\x00\xb9' | b'\xc0\x39' | b'\xc0\x3a' | b'\xc0\x3b'
<req_bad_ch_ffdhe_suites> ::= <Client:bad_ch_ffdhe_suites_record>
<req_bad_ch_rsa_suites> ::= <Client:bad_ch_rsa_suites_record>
<req_bad_ch_sha1_signature_algorithms> ::= <Client:bad_ch_sha1_signature_algorithms_record>
<req_bad_ch_psk_not_last> ::= <Client:bad_ch_psk_not_last_record>
<req_bad_ch_ec_point_formats> ::= <Client:bad_ch_ec_point_formats_record>
<req_bad_ch_mfl> ::= <Client:bad_ch_mfl_record>
<req_bad_ch_12_trailing> ::= <Client:bad_ch_12_trailing_record>
<req_bad_record_overflow> ::= <Client:bad_record_overflow_record>
<req_bad_empty_hs_record> ::= <Client:bad_empty_hs_record>
<bad_empty_hs_record> ::= <ct_handshake> <ver_tls12> b'\x00\x00'
<req_bad_record_overflow_17500> ::= <Client:bad_record_overflow_17500_record>
<bad_record_overflow_17500_record> ::= <ct_handshake> <ver_tls12> b'\x44\x5c' rb'[\x00-\xff]{17500}'
<req_bad_record_overflow_18433> ::= <Client:bad_record_overflow_18433_record>
<bad_record_overflow_18433_record> ::= <ct_handshake> <ver_tls12> b'\x48\x01' rb'[\x00-\xff]{18433}'
<req_bad_ch_trailing_sv_13> ::= <Client:bad_ch_trailing_sv_13_record>
<bad_ch_trailing_sv_13_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_trailing_sv_13>
<hs_bad_ch_trailing_sv_13> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_trailing_sv_13>
<ch_exts_trailing_sv_13> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_sv_trailing> <ch_ext_key_share_p256>
<ch_ext_sv_trailing> ::= <et_supported_versions> <ext_len> <sv_list_13> b'\x00'
<req_bad_ch_ffdhe_share_13> ::= <Client:bad_ch_ffdhe_share_13_record>
<bad_ch_ffdhe_share_13_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_ffdhe_share_13>
<hs_bad_ch_ffdhe_share_13> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_ffdhe_share_13>
<ch_exts_ffdhe_share_13> ::= <vlen16> <ch_ext_groups_ffdhe2048> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_ffdhe_bad>
<ch_ext_groups_ffdhe2048> ::= <et_supported_groups> <ext_len> <groups_ffdhe_only>
<ch_ext_key_share_ffdhe_bad> ::= <et_key_share> <ext_len> <client_shares_ffdhe_bad>
<client_shares_ffdhe_bad> ::= <vlen16> <ks_ffdhe_bad>
<ks_ffdhe_bad> ::= <grp_ffdhe2048> <kx_ffdhe_bad>
<kx_ffdhe_bad> ::= <vlen16> (<ffdhe_p_value> | rb'\x00{255}\x01')
<ffdhe_p_value> ::= rb'[\x00-\xff]{256}' := ffdhe_p_value()
<req_bad_ch_static_dh> ::= <Client:bad_ch_static_dh_record>
<bad_ch_static_dh_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_static_dh>
<hs_bad_ch_static_dh> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_static_dh> <ch_compression_methods> <ch_extensions_12_ecc>
<req_bad_ch_alpn_unknown> ::= <Client:bad_ch_alpn_unknown_record>
<bad_ch_alpn_unknown_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_alpn_unknown>
<hs_bad_ch_alpn_unknown> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_alpn_unknown>
<ch_exts_12_alpn_unknown> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_alpn_unknown> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_alpn_unknown> ::= <et_alpn> <ext_len> <alpn_list_unknown>
<alpn_list_unknown> ::= <vlen16> <alpn_name_unknown>
<alpn_name_unknown> ::= <vlen8> rb'unknown/9\.9'
<req_bad_ch_12_no_reneg> ::= <Client:bad_ch_12_no_reneg_record>
<bad_ch_12_no_reneg_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_12_no_reneg>
<hs_bad_ch_12_no_reneg> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_init_no_reneg>
<ch_extensions_12_init_no_reneg> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret>
<req_bad_ch_12_no_ems> ::= <Client:bad_ch_12_no_ems_record>
<bad_ch_12_no_ems_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_12_no_ems>
<hs_bad_ch_12_no_ems> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_no_ems>
<ch_extensions_12_no_ems> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_renegotiation_info>
<req_bad_ch_unknown_sni> ::= <Client:bad_ch_unknown_sni_record>
<bad_ch_unknown_sni_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_unknown_sni>
<hs_bad_ch_unknown_sni> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_unknown_sni>
<ch_exts_12_unknown_sni> ::= <vlen16> <ch_ext_server_name_unknown> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_server_name_unknown> ::= <et_server_name> <ext_len> <server_name_list_unknown>
<server_name_list_unknown> ::= <vlen16> <server_name_unknown>
<server_name_unknown> ::= <name_type_host_name> <hostname_vec_unknown>
<hostname_vec_unknown> ::= <vlen16> rb'unknown\.invalid'
<req_bad_ch_no_key_share> ::= <Client:bad_ch_no_key_share_record>
<req_bad_ch_ssl3_version> ::= <Client:bad_ch_ssl3_version_record>
<req_bad_ch_rc4_suites> ::= <Client:bad_ch_rc4_suites_record>
<req_bad_ch_12_any> ::= <Client:bad_ch_12_any_record>
<req_bad_ch_13_any> ::= <Client:bad_ch_13_any_record>
<req_bad_ch_psk_no_modes> ::= <Client:bad_ch_psk_no_modes_record>
# the only reactions the spec makes mandatory
<rep_alert_protocol_version> ::= <Server:sr_alert_protocol_version> <Server:sr_connection_closed>?
<rep_alert_illegal_parameter> ::= <Server:sr_alert_illegal_parameter> <Server:sr_connection_closed>?
<rep_alert_decode_error_trailing> ::= <Server:sr_alert_decode_error_trailing> <Server:sr_connection_closed>?
<rep_alert_record_overflow> ::= <Server:sr_alert_record_overflow> <Server:sr_connection_closed>?
<rep_alert_illegal_parameter_psk> ::= <Server:sr_alert_illegal_parameter_psk> <Server:sr_connection_closed>?
<rep_alert_illegal_parameter_ecpf> ::= <Server:sr_alert_illegal_parameter_ecpf> <Server:sr_connection_closed>?
<rep_alert_no_application_protocol> ::= <Server:sr_alert_no_application_protocol> <Server:sr_connection_closed>?
<sr_alert_no_application_protocol> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_no_application_protocol>
<rep_alert_missing_extension> ::= <Server:sr_alert_missing_extension> <Server:sr_connection_closed>?
<rep_alert_other_description> ::= <Server:sr_alert> <Server:sr_connection_closed>?  # [PFB-TLS-T6] see README.md
where forall <x> in <rep_alert_other_description>: tolerated("alert_description_differs") and bytes(<x>)[5:6] == b'\x02'  # [PFB-TLS-T6] see README.md
<rep_psk_no_modes_accepted> ::= <Server:sr_server_hello_13> <Server:sr_change_cipher_spec>? <rep_13_server_flight>  # [PFB-TLS-T7] see README.md
where forall <x> in <rep_psk_no_modes_accepted>: tolerated("psk_without_modes_accepted")  # [PFB-TLS-T7] see README.md
<rep_ecpf_accepted> ::= (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr>)  # [PFB-TLS-T8] see README.md
where forall <x> in <rep_ecpf_accepted>: tolerated("ecpf_without_uncompressed_accepted")  # [PFB-TLS-T8] see README.md
<rep_alert_below_ssl3> ::= <Server:sr_alert_below_ssl3> <Server:sr_connection_closed>  # [PFB-TLS-T9] see README.md
<sr_alert_below_ssl3> ::= <rec_hdr_alert_below_ssl3> <alert_level_any> <alert_desc_any>  # [PFB-TLS-T9] see README.md
<rec_hdr_alert_below_ssl3> ::= <ct_alert> rb'[\x00-\x02]' <byte> <rec_len>  # [PFB-TLS-T9] see README.md
where forall <m> in <sr_alert_below_ssl3>: tolerated("alert_record_version_below_ssl3")  # [PFB-TLS-T9] see README.md
# a server that may do anything: every reply to a TLS 1.3 / TLS 1.2 ClientHello
<rep_any_hello_13> ::= (<rep_hello_13> | <rep_hrr> <state_hrr> | <rep_hrr_cookie> <state_hrr_cookie> | <rep_hrr_cookie_only> <state_hrr_cookie_only> | <rep_error>)
<rep_any_hello_12> ::= (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr> | <rep_other_12> | <rep_error>)  # [PFB-TLS-T12] see README.md
# an oversized plaintext record: no reaction is held against the server (C144/C191); every reply a handshake can meet is accepted
<rep_any_overflow> ::= (<rep_hello_13> | <rep_hrr> <state_hrr> | <rep_hrr_cookie> <state_hrr_cookie> | <rep_hrr_cookie_only> <state_hrr_cookie_only> | <rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr> | <rep_other_12> | <rep_error>)  # [PFB-TLS-T12] see README.md
# a server that must not select the offered suites may select the ECDHE suite, or refuse
# RFC 6066 3 (F93): a server may answer an unrecognized host_name with a warning unrecognized_name alert and go on (NOT RECOMMENDED, not forbidden), with a fatal alert, or with a normal flight
<rep_unknown_sni_12> ::= (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr> | <rep_other_12>  # [PFB-TLS-T12] see README.md
                        | <Server:sr_alert> (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr> | <rep_other_12> | <Server:sr_connection_closed>)  # [PFB-TLS-T12] see README.md
                        | <Server:sr_connection_closed>)
<rep_not_selected_12> ::= (<rep_flight_12_ecdhe> <state_12_ecdhe> | <rep_flight_12_cert_abort> | <rep_flight_12_ecdhe_cr> <state_12_ecdhe_cr> | <rep_error>)  # [PFB-TLS-T12] see README.md
<rep_deprecated_kx_12> ::= (<rep_flight_12_other_cert> <state_12_other_kx> | <rep_flight_12_other_cert_cr> <state_12_other_kx_cr>)  # [PFB-TLS-T5] see README.md
where forall <x> in <rep_deprecated_kx_12>: deprecated_kx_selected(<x>)  # [PFB-TLS-T5] see README.md


# ---- Server replies (classes) ---------------------------------------------------------------------------------------
# TLS 1.2 flights: ServerHello, Certificate*, ServerKeyExchange*, CertificateRequest*, ServerHelloDone (RFC 5246 7.4)
<server_certificate_12> ::= (<Server:sr_certificate_12> | <Server:sr_certificate_12_split>) (<Server:sr_certificate_status> | <Server:sr_certificate_status_split>)?
<rep_flight_12_ecdhe> ::= <Server:sr_server_hello_12_aead> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_split>) <server_hello_done_12>      # the ServerKeyExchange may be split over records (RFC 5246 6.2.1)
<rep_flight_12_ecdhe_cr> ::= <Server:sr_server_hello_12_aead> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_split>) <certificate_request_12> <server_hello_done_12>
<rep_flight_12_cert_abort> ::= <Server:sr_server_hello_12_aead> <server_certificate_12> <Server:sr_alert_fatal_12> <rep_closing_12>  # [PFB-TLS-T12] see README.md
<sr_alert_fatal_12> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_any>  # [PFB-TLS-T12] see README.md
where forall <x> in <rep_flight_12_cert_abort>: tolerated("ecc_suite_then_abort")  # [PFB-TLS-T12] see README.md
# the flights of the key exchanges other than ECDHE: with a server certificate (DHE, static RSA, ...: the client continues with the ClientKeyExchange of that key exchange, after an empty Certificate if the server
# asked for one, RFC 5246 7.4.6, 7.4.7), without one (anonymous, PSK, SRP: RFC 5246 7.4.2, C219; no keys are derived, alerts and the close follow)
<rep_other_12> ::= (<rep_flight_12_other_cert> <state_12_other_kx> | <rep_flight_12_other_cert_cr> <state_12_other_kx_cr> | <rep_flight_12_other_nocert> <state_12_other> | <rep_flight_12_ecdh> <state_12_ecdhe> | <rep_flight_12_ecdh_cr> <state_12_ecdhe_cr>)
# F126 (RFC 8422 5.4: no ServerKeyExchange for ECDH_ECDSA and ECDH_RSA): ServerHello, Certificate, CertificateRequest*, ServerHelloDone; the client continues with the ClientKeyExchange of the ECDHE
# states: ClientECDiffieHellmanPublic on the curve of the server's certificate (the layer derives the pre-master secret from the certificate key, tlsc.py on_cke kind "ecdh")
<rep_flight_12_ecdh> ::= <Server:sr_server_hello_12_ecdh> <server_certificate_12> <server_hello_done_12>
<rep_flight_12_ecdh_cr> ::= <Server:sr_server_hello_12_ecdh> <server_certificate_12> <certificate_request_12> <server_hello_done_12>
<rep_flight_12_ecdh_ns> ::= <Server:sr_server_hello_12_ecdh_ns> <server_certificate_12> <server_hello_done_12>
<rep_flight_12_ecdh_cr_ns> ::= <Server:sr_server_hello_12_ecdh_ns> <server_certificate_12> <certificate_request_12> <server_hello_done_12>
<rep_flight_12_other_cert> ::= <Server:sr_server_hello_12_other> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <server_hello_done_12>
<rep_flight_12_other_cert_cr> ::= <Server:sr_server_hello_12_other> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <certificate_request_12> <server_hello_done_12>
<rep_flight_12_other_nocert> ::= <Server:sr_server_hello_12_nocert> <server_certificate_12>? (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <certificate_request_12>? <server_hello_done_12>
# RFC 4279 2: PSK flight: ServerHello, an optional ServerKeyExchange that carries the psk_identity_hint, ServerHelloDone (no Certificate); RFC 5489 2: the ECDHE_PSK flight has the ServerKeyExchange with the hint and the ECDH parameters
<rep_flight_12_psk> ::= <Server:sr_server_hello_12_psk> (<Server:sr_server_key_exchange_psk> | <Server:sr_server_key_exchange_split>)? <server_hello_done_12>
<rep_flight_12_ecdhe_psk> ::= <Server:sr_server_hello_12_ecdhe_psk> (<Server:sr_server_key_exchange_ecdhe_psk> | <Server:sr_server_key_exchange_split>) <server_hello_done_12>
# the same flights after a ClientHello that offered TLS 1.3: the ServerHello random carries no downgrade sentinel
<rep_flight_12_ecdhe_ns> ::= <Server:sr_server_hello_12_aead_ns> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_split>) <server_hello_done_12>
<rep_flight_12_ecdhe_cr_ns> ::= <Server:sr_server_hello_12_aead_ns> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_split>) <certificate_request_12> <server_hello_done_12>
<rep_other_12_ns> ::= (<rep_flight_12_other_cert_ns> <state_12_other_kx> | <rep_flight_12_other_cert_cr_ns> <state_12_other_kx_cr> | <rep_flight_12_other_nocert_ns> <state_12_other> | <rep_flight_12_ecdh_ns> <state_12_ecdhe> | <rep_flight_12_ecdh_cr_ns> <state_12_ecdhe_cr>)
<rep_flight_12_other_cert_ns> ::= <Server:sr_server_hello_12_other_ns> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <server_hello_done_12>
<rep_flight_12_other_cert_cr_ns> ::= <Server:sr_server_hello_12_other_ns> <server_certificate_12> (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <certificate_request_12> <server_hello_done_12>
<rep_flight_12_other_nocert_ns> ::= <Server:sr_server_hello_12_nocert_ns> <server_certificate_12>? (<Server:sr_server_key_exchange_ecdhe> | <Server:sr_server_key_exchange_dhe> | <Server:sr_server_key_exchange_split>)? <certificate_request_12>? <server_hello_done_12>
# the TLS 1.2 ServerHello of a server that ends in a downgrade sentinel; the rest of its flight is not parsed in detail (the client aborts at the ServerHello)
<rep_flight_12_downgrade> ::= (<Server:sr_server_hello_12_aead_dg> | <Server:sr_server_hello_12_other_dg> | <Server:sr_server_hello_12_nocert_dg>) <Server:sr_hs_record_11>* <server_hello_done_12>?
<rep_hello_13> ::= (<Server:sr_server_hello_13> <Server:sr_change_cipher_spec>? <rep_13_server_flight> | <Server:sr_server_hello_13_psk> <Server:sr_change_cipher_spec>? <rep_13_server_flight_psk>)
# the flight after a ServerHello that selected the PSK: no Certificate, no CertificateVerify (RFC 9846 4.5.1); EncryptedExtensions, Finished
<rep_13_server_flight_psk> ::= (<Server:sr_enc_encrypted_extensions> (<Server:sr_enc_finished> <state_13_client_finished> | <rep_13_closing>) | <rep_13_closing> | <Server:sr_alert> <Server:sr_connection_closed>)
# RFC 9846 5.1: several handshake messages may share one record: the server's flight in one protected record (EE+Certificate+CertificateVerify+Finished) or in two (the first without Finished)
<rep_13_server_flight> ::= (<Server:sr_enc_encrypted_extensions> <rep_13_after_ee> | <Server:sr_enc_flight_whole> <state_13_client_finished> | <Server:sr_enc_flight_part> <Server:sr_enc_finished> <state_13_client_finished>
                          | <Server:sr_enc_run_EC> <rep_13_after_ec> | <Server:sr_enc_run_ER> <rep_13_after_er> | <Server:sr_enc_run_ERC> <rep_13_after_erc>
                          | <Server:sr_enc_run_ERCV> <Server:sr_enc_finished> <state_13_client_finished_cert> | <Server:sr_enc_run_ERCVF> <state_13_client_finished_cert> | <rep_13_closing>
                          | <Server:sr_alert> <Server:sr_connection_closed>)      # RFC 9846 7: alerts go out as plaintext while no key is established (wolfSSL aborts on an invalid key share so)
<rep_13_after_ee> ::= (<Server:sr_enc_certificate> <rep_13_after_ec> | <Server:sr_enc_run_CV> <Server:sr_enc_finished> <state_13_client_finished> | <Server:sr_enc_run_CVF> <state_13_client_finished>
                     | <Server:sr_enc_certificate_request> <rep_13_after_er>
                     | <Server:sr_enc_run_RC> <rep_13_after_erc> | <Server:sr_enc_run_RCV> <Server:sr_enc_finished> <state_13_client_finished_cert> | <Server:sr_enc_run_RCVF> <state_13_client_finished_cert>
                     | <rep_13_closing>)
<rep_13_after_ec> ::= (<Server:sr_enc_certificate_verify> <Server:sr_enc_finished> <state_13_client_finished> | <Server:sr_enc_run_VF> <state_13_client_finished>)
<rep_13_after_er> ::= (<Server:sr_enc_certificate> <rep_13_after_erc> | <Server:sr_enc_run_CV> <Server:sr_enc_finished> <state_13_client_finished_cert> | <Server:sr_enc_run_CVF> <state_13_client_finished_cert>
                     | <rep_13_closing>)    # no certificate to offer: the server aborts after asking (RFC 9846 4.4.2.4, 6.2)
<rep_13_after_erc> ::= (<Server:sr_enc_certificate_verify> <Server:sr_enc_finished> <state_13_client_finished_cert> | <Server:sr_enc_run_VF> <state_13_client_finished_cert>)
<rep_13_closing> ::= (<sr_enc_alert_g> (<sr_enc_alert_g> <Server:sr_connection_closed> | <Server:sr_connection_closed>) | <Server:sr_connection_closed>)      # an error alert may be followed by a close_notify (GnuTLS)
<rep_closing_late_13> ::= <unsolicited_13>* <rep_13_closing>
# RFC 9846 E.4 (C181): a server that received a non-empty legacy_session_id MUST send the change_cipher_spec record right after its first handshake message, a HelloRetryRequest included. The HelloRetryRequest itself is
# always accepted and the grammar WAITS for the record: the HelloRetryRequest that echoes a non-empty session id (<sr_hello_retry_request_sid>) is followed by a change_cipher_spec packet that is NOT optional, so the
# reply fails only if the next record is no change_cipher_spec, if the server closes, or if it sends nothing within the response timeout; the one that echoes an empty id leaves the record optional (RFC 9846 D.4).
<rep_hrr> ::= (<Server:sr_hello_retry_request> <Server:sr_change_cipher_spec>? | <Server:sr_hello_retry_request_sid> <Server:sr_change_cipher_spec>)
<rep_hrr_cookie> ::= (<Server:sr_hello_retry_request_cookie> <Server:sr_change_cipher_spec>? | <Server:sr_hello_retry_request_cookie_sid> <Server:sr_change_cipher_spec>)
<rep_hrr_cookie_only> ::= (<Server:sr_hello_retry_request_cookie_only> <Server:sr_change_cipher_spec>? | <Server:sr_hello_retry_request_cookie_only_sid> <Server:sr_change_cipher_spec>)
<rep_error> ::= <Server:sr_alert>? <Server:sr_connection_closed>

# ---- TLS 1.2 after ServerHelloDone (RFC 5246 7.3): the client continues with ClientKeyExchange, ChangeCipherSpec, Finished.
# RFC 5246 7.4.1.1: a HelloRequest may arrive at any time (the client ignores it during a handshake); a server may also abort the handshake on its own initiative (RFC 5246 7.2.2)
<state_12_ecdhe> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_ecdhe_12> | <ex_kex_ecdhe_split_12> | <ex_kex_ecdhe_badpoint_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
# the server asked for a client certificate: the client without one sends a Certificate with an empty list (RFC 5246 7.4.6), then continues
<state_12_ecdhe_cr> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_ecdhe_cr_coalesced_12> | <ex_kex_ecdhe_cr_badpoint_12> | <ex_kex_ecdhe_cr_12> | <ex_kex_ecdhe_cr_auth_12> | <ex_kex_ecdhe_cr_badpair_12> | <ex_kex_ecdhe_cr_badtype_12> | <ex_kex_ecdhe_cr_badscheme_12> | <ex_kex_ecdhe_cr_rsa_cert_12> | <ex_kex_ecdhe_cr_nocert_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <rep_closing_12p>)
<ex_kex_ecdhe_cr_12> ::= <req_kex_ecdhe_cr_12> (<state_12_ccs> | <ex_kex_ecdhe_cr_empty_cv_12>)
# RFC 8422 3 (C320, C238): a client whose certificate does not fit sends an empty Certificate, and "the CertificateVerify MUST NOT be sent"; RFC 5246 7.4.6 (C231): the client MUST send a Certificate when one is requested
<ex_kex_ecdhe_cr_empty_cv_12> ::= <req_kex_ecdhe_cr_empty_cv_12> <rep_closing_12>
<req_kex_ecdhe_cr_empty_cv_12> ::= <Client:client_certificate_verify_plain_record_12>
# RFC 5246 7.4.6 (C231 final decision): the spec makes no reaction mandatory for a ClientKeyExchange without a Certificate after a CertificateRequest (the server may go on without client
# authentication or send handshake_failure): every reply is accepted: an alert and the close, the close, or silence (timer), after which the session goes on with ChangeCipherSpec
<ex_kex_ecdhe_cr_nocert_12> ::= <req_kex_ecdhe_cr_nocert_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_cr_nocert_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_record>
<ex_kex_ecdhe_cr_bad_cv_12> ::= <req_kex_ecdhe_cr_bad_cv_12> <rep_closing_12>
<ex_kex_ecdhe_cr_badpair_12> ::= <req_kex_ecdhe_cr_badpair_12> (<TimerControl:app_timer_start> <Client:cke_ecdhe_record> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>) | <rep_closing_12>)   # a server may abort right after the Certificate
<req_kex_ecdhe_cr_badpair_12> ::= <Client:client_certificate_badpair_record_12>
<ex_kex_ecdhe_cr_badtype_12> ::= <req_kex_ecdhe_cr_badtype_12> (<TimerControl:app_timer_start> <Client:cke_ecdhe_record> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>) | <rep_closing_12>)   # a server may abort right after the Certificate
<req_kex_ecdhe_cr_badtype_12> ::= <Client:client_certificate_badtype_record_12>
# RFC 8422 3.1, 5.6 (C321, C329): a client Certificate whose key is not an ECDSA/EdDSA key (RSA); RFC 5246 7.4.8 (C238): the CertificateVerify directly after the ClientKeyExchange: here it comes before it;
# no reaction is mandatory: every reply is accepted
<ex_kex_ecdhe_cr_rsa_cert_12> ::= <req_kex_ecdhe_cr_rsa_cert_12> (<TimerControl:app_timer_start> <Client:cke_ecdhe_record> <Client:client_certificate_verify_rsa_record_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>) | <rep_closing_12>)   # a server may abort right after the Certificate
<req_kex_ecdhe_cr_rsa_cert_12> ::= <Client:client_certificate_rsa_record_12>
<req_kex_ecdhe_cr_cv_early_12> ::= <Client:client_certificate_verify_plain_record_12>
# RFC 9155 5 (C359): "MD5 and SHA-1 MUST NOT be used for digital signatures": a CertificateVerify labeled ecdsa_sha1: the server aborts the handshake with illegal_parameter
<ex_kex_ecdhe_cr_sha1_cv_12> ::= <req_kex_ecdhe_cr_sha1_cv_12> <rep_sha1_cv_12>
# with a real client certificate: only illegal_parameter (audit sha1cv); with an empty Certificate the request also breaks RFC 5246 7.4.8 (unexpected_message etc. are allowed, final decision on C359)
<rep_sha1_cv_12> ::= (<Server:sr_alert> | <Server:sr_enc_alert_12>)* <Server:sr_connection_closed>
where forall <m> in <rep_sha1_cv_12>: audit_ok("sha1cv", <m>)
<req_kex_ecdhe_cr_sha1_cv_12> ::= <Client:client_certificate_verify_sha1_record_12>
<ex_kex_ecdhe_cr_badscheme_12> ::= <req_kex_ecdhe_cr_badscheme_12> (<TimerControl:app_timer_start> (<req_kex_ecdhe_cr_badscheme_rest_12> | <req_kex_ecdhe_cr_cv_early_12>) (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>) | <rep_closing_12>)   # a server may abort right after the Certificate; both requests start with the same Certificate
<req_kex_ecdhe_cr_badscheme_12> ::= <Client:client_certificate_record_12>
<req_kex_ecdhe_cr_badscheme_rest_12> ::= <Client:cke_ecdhe_record> <Client:client_certificate_verify_badscheme_record_12>
<req_kex_ecdhe_cr_bad_cv_12> ::= <Client:client_certificate_verify_bad_record_12>
<ex_kex_ecdhe_cr_auth_12> ::= <req_kex_ecdhe_cr_auth_pre_12> (<req_kex_ecdhe_cr_auth_12> <state_12_ccs> | <ex_kex_ecdhe_cr_bad_cv_12> | <ex_kex_ecdhe_cr_sha1_cv_12>)
<req_kex_ecdhe_cr_auth_pre_12> ::= <Client:client_certificate_record_12> <Client:cke_ecdhe_record>
<req_kex_ecdhe_cr_auth_12> ::= <Client:client_certificate_verify_record_12>
<req_kex_ecdhe_cr_12> ::= <Client:client_certificate_empty_record_12> <Client:cke_ecdhe_record>
# PSK: the ClientKeyExchange carries the psk_identity (RFC 4279 2); an identity the server does not know may be answered with unknown_psk_identity or decrypt_error, or the handshake goes on with a wrong key (RFC 4279 5.1): every reply is accepted
<state_12_psk> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_psk_12> | <ex_kex_psk_badid_12> | <ex_kex_psk_badutf8_12> | <ex_kex_psk_long_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
<ex_kex_psk_12> ::= <req_kex_psk_12> <state_12_ccs>
<req_kex_psk_12> ::= <Client:cke_psk_record>
<ex_kex_psk_badid_12> ::= <req_kex_psk_badid_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_psk_badid_12> ::= <TimerControl:app_timer_start> <Client:cke_psk_badid_record>
# a psk_identity that is not valid UTF-8 (RFC 4279 5.1 MUST): no reaction is mandatory, every reply is accepted
<ex_kex_psk_badutf8_12> ::= <req_kex_psk_badutf8_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_psk_badutf8_12> ::= <TimerControl:app_timer_start> <Client:cke_psk_badutf8_record>
# an identity of 128 octets that two of the three servers are configured with (the example server of wolfSSL knows one identity only and refuses it): every reply is accepted
<ex_kex_psk_long_12> ::= <req_kex_psk_long_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_psk_long_12> ::= <TimerControl:app_timer_start> <Client:cke_psk_long_record>
<state_12_ecdhe_psk> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_ecdhe_psk_12> | <ex_kex_ecdhe_psk_badid_12> | <ex_kex_ecdhe_psk_badutf8_12> | <ex_kex_ecdhe_psk_long_12> | <ex_kex_ecdhe_psk_plain_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
<ex_kex_ecdhe_psk_12> ::= <req_kex_ecdhe_psk_12> <state_12_ccs>
<req_kex_ecdhe_psk_12> ::= <Client:cke_ecdhe_psk_record>
<ex_kex_ecdhe_psk_badid_12> ::= <req_kex_ecdhe_psk_badid_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_psk_badid_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_psk_badid_record>
<ex_kex_ecdhe_psk_badutf8_12> ::= <req_kex_ecdhe_psk_badutf8_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_psk_badutf8_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_psk_badutf8_record>
# RFC 5489 2: the ECDHE_PSK ClientKeyExchange MUST be the ec_diffie_hellman_psk form (identity and ECPoint); this request sends the plain psk form (identity only) and accepts every reply
<ex_kex_ecdhe_psk_plain_12> ::= <req_kex_ecdhe_psk_plain_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_psk_plain_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_psk_plain_record>
<ex_kex_ecdhe_psk_long_12> ::= <req_kex_ecdhe_psk_long_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_psk_long_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_psk_long_record>
# the flights of key exchanges other than ECDHE with a certificate (DHE, static RSA): the client continues with the ClientKeyExchange of that key exchange (RFC 5246 7.4.7.1, 7.4.7.2), after an empty
# Certificate if the server asked for one (RFC 5246 7.4.6); the layer beneath the grammar derives the keys of the GCM suites of these key exchanges (SUITES12), the predicates select the exchange of the negotiated suite
<ex_kex_other_12> ::= <req_kex_other_12> <state_12_ccs>
<req_kex_other_12> ::= <Client:cke_other_record>
<ex_kex_other_cr_12> ::= <req_kex_other_cr_12> <state_12_ccs>
<req_kex_other_cr_12> ::= <Client:client_certificate_empty_record_12> <Client:cke_other_record>
<state_12_other_kx> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_other_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
<state_12_other_kx_cr> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_kex_other_cr_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
<state_12_other> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <ex_unexpected_finished_12> | <rep_closing_12p>)
<ex_kex_ecdhe_12> ::= <req_kex_ecdhe_12> <state_12_ccs>
# RFC 8422 5.11 (C334): "each party MUST validate the public key sent by its peer in the ClientKeyExchange": an ECPoint that is not on the curve; the spec names no reaction
# (a server may abort or go on, then the Finished does not verify): every reply is accepted
<ex_kex_ecdhe_badpoint_12> ::= <req_kex_ecdhe_badpoint_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_badpoint_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_badpoint_record>
<ex_kex_ecdhe_cr_badpoint_12> ::= <req_kex_ecdhe_cr_badpoint_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_cr_badpoint_12> ::= <TimerControl:app_timer_start> <Client:client_certificate_empty_record_12> <Client:cke_ecdhe_badpoint_record>
<req_kex_ecdhe_12> ::= <Client:cke_ecdhe_record>
# RFC 5246 6.2.1 (F15): "a single message MAY be fragmented across several records": the ClientKeyExchange in two records (the length octet of the ECPoint in the first, the point in the second); a server that
# does not reassemble handshake messages of TLS 1.2 may abort: every reply is accepted
<ex_kex_ecdhe_split_12> ::= <req_kex_ecdhe_split_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_split_12> ::= <TimerControl:app_timer_start> <Client:cke_ecdhe_split_record>
<cke_ecdhe_split_record> ::= <cke_split_rec1> <cke_split_rec2>
<cke_split_rec1> ::= <sent_rec_hdr_hs12> <ht_client_key_exchange> <hs_len_cke_split> <cke_split_part1>
<cke_split_rec2> ::= <sent_rec_hdr_hs12> <cke_split_part2>
<cke_split_part1> ::= <cke_split_olen>
<cke_split_part2> ::= <ecdh_point>
<cke_split_olen> ::= <byte>
<hs_len_cke_split> ::= b'\x00' <byte>{2}
# RFC 5246 6.2.1: "multiple client messages of the same ContentType MAY be coalesced into a single TLSPlaintext record": the empty Certificate and the ClientKeyExchange in one record
<ex_kex_ecdhe_cr_coalesced_12> ::= <req_kex_ecdhe_cr_coalesced_12> (<TimerEvent:app_timer_expired> <state_12_ccs> | <rep_closing_12>)
<req_kex_ecdhe_cr_coalesced_12> ::= <TimerControl:app_timer_start> <Client:client_cert_cke_record_12>
<client_cert_cke_record_12> ::= <sent_rec_hdr_hs12> <hs_ccert12> <hs_cke_ecdhe>
# after ClientKeyExchange the client sends ChangeCipherSpec (RFC 5246 7.1), then the Finished of the new connection state
<state_12_ccs> ::= <unsol_pt_12>* (<ex_user_canceled_12> | <ex_ccs_12> | <ex_close_notify_12> | <ex_fatal_alert_12> | <ex_fatal_alert_ext_12> | <rep_closing_12p>)      # RFC 5246 7.2.2: the client may send a fatal alert after its ClientKeyExchange
<ex_ccs_12> ::= <req_ccs_12> <state_12_finished>
<req_ccs_12> ::= <Client:client_ccs_record>
<state_12_finished> ::= <unsol_pt_12>* (<ex_finished_12> | <ex_finished_bad_12> | <ex_user_canceled_12f> | <ex_close_notify_12f> | <ex_fatal_alert_prot_12f> | <rep_closing_12p>)
# RFC 5246 7.2.1 (F89): the client may close with a close_notify protected under the new write state before its Finished; every reply is accepted: alerts and the close, or the close
# RFC 5246 7.2.2 (F90): a fatal alert protected under the new write state (the handshake is over for the client): the server closes, with an optional alert before
<ex_fatal_alert_prot_12f> ::= <req_fatal_alert_prot_12f> <rep_closing_12>
<req_fatal_alert_prot_12f> ::= <Client:enc_fatal_alert_record_12>
<ex_fatal_alert_prot_12c> ::= <req_fatal_alert_prot_12c> <rep_closing_12>
<req_fatal_alert_prot_12c> ::= <Client:enc_fatal_alert_record_12>
<enc_fatal_alert_record_12> ::= <sent_rec_hdr_alert12> <enc_cfa12>
<enc_cfa12> ::= rb'[\x00-\xff]+' := protect12_alert(<inner_cfa12>)
<inner_cfa12> ::= <alert_level_fatal> <alert_desc_fatal>
# RFC 5246 7.2.2 (F90): user_canceled at level warning, protected under the new write state; the server may close or ignore the warning (timer), then the client's close_notify
<ex_user_canceled_12f> ::= <req_user_canceled_12f> (<TimerEvent:app_timer_expired> <ex_close_notify_12f> | <rep_closing_12>)
<req_user_canceled_12f> ::= <TimerControl:app_timer_start> <Client:enc_user_canceled_record_12>
<ex_close_notify_12f> ::= <req_close_notify_12f> <rep_closing_12>
<req_close_notify_12f> ::= <Client:enc_close_notify_record_12>
<ex_finished_bad_12> ::= <req_finished_bad_12> <rep_closing_12>
<req_finished_bad_12> ::= <Client:finished_bad_record_12>
<ex_finished_12> ::= <req_finished_12> <rep_kex_12>
<req_finished_12> ::= <Client:finished_record_12>
# the server's answer: [NewSessionTicket,] ChangeCipherSpec, Finished (RFC 5246 7.3, RFC 5077 3.4)
<rep_kex_12> ::= (<Server:sr_new_session_ticket_12>? <Server:sr_change_cipher_spec> <Server:sr_enc_finished_12> <state_12_connected> | <rep_closing_12>)
# a server that accepts a ClientHello of version 0x0302 may negotiate TLS 1.1 (RFC 5246 E.1): a flight of plaintext handshake records of version 0x0302; the client then closes
# every reply a first ClientHello can meet, an old (TLS 1.1) ServerHello flight included
<rep_any_old> ::= (<rep_any_overflow> | <rep_flight_11> <ex_close_notify_11>)  # [PFB-TLS-C2] see README.md
<rep_old_hello_12> ::= (<rep_any_hello_12> | <rep_flight_11> <ex_close_notify_11>)  # [PFB-TLS-C2] see README.md
<rep_flight_11> ::= <Server:sr_server_hello_11> <Server:sr_hs_record_11>* <Server:sr_server_hello_done>
<ex_close_notify_11> ::= <req_close_notify_12> (<rep_closure> | <Server:sr_connection_closed>)  # [PFB-TLS-C2] see README.md
<sr_server_hello_11> ::= <rec_hdr_hs> <hs_server_hello_11>
<hs_server_hello_11> ::= <ht_server_hello> <hs_len> <ver_tls11> <random32> <opaque8> <cipher_suite_11_any> <comp_method_any> <sh11_extensions>?
# RFC 9846 E.5 (C182, C183): no RC4, NULL, export or single-DES suite is negotiated in any version: the TLS 1.1 ServerHello takes the filtered suite sets of the TLS 1.2 ServerHello
<cipher_suite_11_any> ::= <cipher_suite_12_protected_any> | <cipher_suite_12_other_any>
# RFC 9846 E.5 (C186): truncated_hmac (type 4) is not used: the TLS 1.1 ServerHello answers a hello that never offered it
<sh11_extensions> ::= <vlen16_small> <ext_sh11>*
<ext_sh11> ::= <ext_type_sh11> <ext_len> <ext_data>
<ext_type_sh11> ::= rb'[\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea\xfa\xfe\xff]' <byte> | b'\x00' rb'[\x00-\x03\x05-\x28\x2a\x2c-\x32\x34-\xff]'
<sr_hs_record_11> ::= <rec_hdr_hs> <hs_record_11>
<hs_record_11> ::= <ht_record_11> <opaque24>
<ht_record_11> ::= rb'[\x0b-\x0d\x16]'            # Certificate, ServerKeyExchange, CertificateRequest, CertificateStatus
<rep_closing_12> ::= (<Server:sr_alert> | <Server:sr_enc_alert_12>)* <Server:sr_connection_closed>
# RFC 5246 7.2.2 (F90): user_canceled "is generally a warning" and "should be followed by a close_notify": the client's warning in the middle of the handshake, then the server's reaction (it may close
# or ignore the warning, which the timer detects) and the close_notify of the client
<ex_user_canceled_12> ::= <req_user_canceled_12> (<TimerEvent:app_timer_expired> <ex_close_notify_12> | <rep_closing_12>)
<req_user_canceled_12> ::= <TimerControl:app_timer_start> <Client:alert_user_canceled>
<alert_user_canceled> ::= <sent_rec_hdr_alert> <alert_level_warning> <alert_desc_user_canceled>
<ex_close_notify_12> ::= <req_close_notify_12> (<rep_closure> | <rep_closure_unanswered>)                          # RFC 5246 7.2.1  # [PFB-TLS-T10] see README.md
<rep_closure_unanswered> ::= <Server:sr_connection_closed>  # [PFB-TLS-T10] see README.md
where forall <x> in <rep_closure_unanswered>: tolerated("close_notify_unanswered")  # [PFB-TLS-T10] see README.md
<req_close_notify_12> ::= <Client:alert_close_notify>
<ex_fatal_alert_12> ::= <req_fatal_alert_12> <rep_closing>                            # RFC 5246 7.2.2
# RFC 6066 9 (C265, F101): the alerts certificate_unobtainable (111), unrecognized_name (112), bad_certificate_status_response (113) and bad_certificate_hash_value (114) are sent only to a peer that sent an extended hello:
# the description is drawn from them only when the ServerHello carried extensions (ext_alert_desc); <alert_desc_fatal> holds none of them
<ex_fatal_alert_ext_12> ::= <req_fatal_alert_ext_12> <rep_closing>
where forall <x> in <ex_fatal_alert_ext_12>: sh12_has_extensions(<x>)      # RFC 6066 9 (C265, F101): the exchange is offered only after a ServerHello that carried extensions; the other alternatives of every state that offers it stay satisfiable
<req_fatal_alert_ext_12> ::= <Client:alert_fatal_ext>
<alert_fatal_ext> ::= <alert_fatal_ext_body>
<alert_fatal_ext_body> ::= <sent_rec_hdr_alert> <alert_level_fatal> <alert_desc_ext_12>
<alert_desc_ext_12> ::= <alert_desc_certificate_unobtainable> | <alert_desc_unrecognized_name> | <alert_desc_bad_certificate_status_response> | <alert_desc_bad_certificate_hash_value>
# RFC 6066 9 (C265, F101): the four alerts are plain alternatives (no generator); a predicate on the ServerHello's extension block crashed Fandango's repair (StepException) when no alternative was satisfiable, so it is not used
<req_fatal_alert_12> ::= <Client:alert_fatal>
# A request that breaks a mandatory requirement: Finished before ClientKeyExchange/ChangeCipherSpec (RFC 5246 7.4.9: "It
# is a fatal error if a Finished message is not preceded by a ChangeCipherSpec message at the appropriate point").
<ex_unexpected_finished_12> ::= <req_unexpected_finished_12> <rep_unexpected>
<req_unexpected_finished_12> ::= <Client:plain_finished_record>
<rep_closure> ::= <Server:sr_alert> <Server:sr_connection_closed>                 # RFC 9846 6.1, RFC 5246 7.2.1 (C160): close_notify (or an error alert) precedes the close
<rep_closing> ::= <Server:sr_alert>? <Server:sr_connection_closed>
<rep_unexpected> ::= <Server:sr_alert>? <Server:sr_connection_closed>

# ---- TLS 1.2 CONNECTED (RFC 5246 7.3): application data, closure, a record that cannot be decrypted
<state_12_connected> ::= <unsol_enc_12>* <connected_12e>
<unsolicited_12> ::= <Server:sr_enc_hello_request_12>                               # RFC 5246 7.4.1.1
<connected_12> ::= (<connected_12_open> | <rep_closing_12>)
<connected_12e> ::= (<connected_12_open> | <rep_closing_12e>)      # F90: the prefix <unsol_enc_12>* takes the non-closing warning alerts, so the closing form starts with an alert that closes (no ambiguity with <rep_closing_12>)
<connected_12_open> ::= (<ex_app_data_12> | <ex_fatal_alert_prot_12c> | <ex_no_renegotiation_12> | <ex_renegotiation_12> | <ex_renegotiation_resume_12> | <ex_renegotiation_13offer_12> | <ex_renegotiation_bad_12> | <ex_close_notify_12c> | <ex_garbage_record_12> | <ex_cbc_bad_padding_12> | <ex_cbc_bad_length_12> | <ex_cbc_bad_mac_12> | <ex_mfl_overflow_12>)
<state_12_connected_open> ::= <unsol_enc_12>* <connected_12_open>
# A timer starts before the request it guards, but Fandango may need longer than the timer to generate the request (it holds candidates back until one adds coverage). The expiry then
# precedes the request and the server's answer comes after the expiry (an expiry that arrives right after the answer, before the cancel is generated, is accepted the same way): a late answer is accepted after the expiry (the same answers as without it), never a state of its own.
<after_expiry_12> ::= <unsolicited_12>* (<connected_12> | <Server:sr_enc_app_data_12> <state_12_connected> | <Server:sr_enc_alert_12> <state_12_connected_open>)
<ex_app_data_12> ::= <req_app_data_12> <rep_app_data_12>                              # RFC 5246 10
<req_app_data_12> ::= <TimerControl:app_timer_start> <Client:app_data_record_12>
<rep_app_data_12> ::= (<unsolicited_12> (<TimerControl:app_timer_cancel> <state_12_connected> | <Server:sr_enc_app_data_12> <rep_closing_12>) |          # a server that renegotiates on its own initiative (Mbed TLS renegotiate=1) answers with a HelloRequest (RFC 5246 7.4.1.1)
                      <Server:sr_enc_app_data_12> (<TimerControl:app_timer_cancel> <state_12_connected> | <TimerEvent:app_timer_expired> <state_12_connected> | <rep_closing_12>) | <TimerEvent:app_timer_expired> <after_expiry_12> | <rep_closing_12>)
# RFC 5246 7.4.1.1: the client answers a HelloRequest with a ClientHello (renegotiation, RFC 5746 3.5: renegotiation_info = the
# client verify_data of the first handshake) or, RFC 5246 7.2.2, with a warning no_renegotiation; the server may also ignore either
<ex_no_renegotiation_12> ::= <req_no_renegotiation_12> <rep_no_renegotiation_12>
<req_no_renegotiation_12> ::= <TimerControl:app_timer_start> <Client:enc_no_renegotiation_record_12>
<rep_no_renegotiation_12> ::= (<Server:sr_enc_app_data_12> <TimerControl:app_timer_cancel> <state_12_connected> | <TimerEvent:app_timer_expired> <after_expiry_12> | <rep_closing_12>)
<ex_renegotiation_12> ::= <req_renegotiation_12> <rep_renegotiation_12>
# RFC 9846 4.2.2 (C5): a renegotiation ClientHello of a TLS 1.2 connection that offers TLS 1.3 (supported_versions, key_share): the server keeps its version, it MUST NOT negotiate TLS 1.3 (audit_ok("reneg13") on the reply)
<ex_renegotiation_13offer_12> ::= <req_renegotiation_13offer_12> <rep_renegotiation_12>
<req_renegotiation_13offer_12> ::= <TimerControl:app_timer_start> <Client:renegotiation_ch13_record_12>
<req_renegotiation_12> ::= <TimerControl:app_timer_start> <Client:renegotiation_ch_record_12>
# RFC 5246 7.3, 7.4.1.1, RFC 5746 3.5 (F75, F76, F105): the server answers a renegotiation ClientHello with a full second handshake inside the connection. Its flight arrives protected under the
# current connection state (ServerHello, Certificate, ServerKeyExchange, [CertificateRequest], ServerHelloDone, each message in its own protected record, parsed by the converter pair
# protect12_hs/unprotect); the client answers with [empty Certificate,] ClientKeyExchange and a ChangeCipherSpec, both protected under the old write state, and a Finished under the new keys;
# the server's ChangeCipherSpec (protected under the old read state) and Finished close the handshake and the session returns to <state_12_connected>.
# The ServerHello is the first protected handshake record of the reply; with renegotiation_info of the first handshake its renegotiated_connection must be client_verify_data || server_verify_data
# (audit_ok("sh12") / "reneg13" of the layer beneath the grammar), without it the reply is accepted as it is. Any alert, silence (timer) and the close stay accepted.
<rep_renegotiation_12> ::= (<rep_reneg_flight_12> <TimerControl:app_timer_cancel> <state_12_reneg_kx> | <rep_reneg_flight_cr_12> <TimerControl:app_timer_cancel> <state_12_reneg_kx_cr> | <Server:sr_enc_alert_12> <TimerEvent:app_timer_expired> <state_12_connected> | <TimerEvent:app_timer_expired> (<after_expiry_12> | <rep_reneg_flight_12> <state_12_reneg_kx> | <rep_reneg_flight_cr_12> <state_12_reneg_kx_cr>) | <rep_closing_12> | <rep_unprotected_alert_12> | <Server:sr_enc_app_data_12>+ (<TimerEvent:app_timer_expired> <state_12_connected> | <rep_closing_12>))      # application data of the server is no reply to the ClientHello but no violation (RFC 5246 6.2.1)  # [PFB-TLS-T11] see README.md
<rep_unprotected_alert_12> ::= <Server:sr_alert_unprotected_12> <Server:sr_connection_closed>  # [PFB-TLS-T11] see README.md
<sr_alert_unprotected_12> ::= <rec_hdr_alert> (<byte>{8} | <byte>{16}) <alert_level_fatal> <alert_desc_any>  # [PFB-TLS-T11] see README.md
where forall <m> in <sr_alert_unprotected_12>: tolerated("unprotected_alert_after_ccs")  # [PFB-TLS-T11] see README.md
# RFC 5246 7.3, F75: resumption by session id inside the connection: the renegotiation ClientHello offers the session id and the cipher suite of the session; the server either
# resumes (ServerHello with the same session id, then its ChangeCipherSpec and Finished, then the client's ChangeCipherSpec and Finished) or refuses by a new session id and a full handshake (<rep_renegotiation_12>)
<ex_renegotiation_resume_12> ::= <req_renegotiation_resume_12> <rep_renegotiation_resume_12>
<req_renegotiation_resume_12> ::= <TimerControl:app_timer_start> <Client:renegotiation_resume_ch_record_12>
<rep_renegotiation_resume_12> ::= (<Server:sr_enc_sh12r> <Server:sr_enc_ccs_12r> <Server:sr_enc_finished_12> <TimerControl:app_timer_cancel> <state_12_reneg_resume> | <rep_renegotiation_12>)
<state_12_reneg_resume> ::= <unsol_enc_12>* (<ex_ccs_reneg_resume_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_ccs_reneg_resume_12> ::= <req_ccs_reneg_12> <state_12_reneg_resume_fin>
<state_12_reneg_resume_fin> ::= <unsol_enc_12>* (<ex_finished_reneg_resume_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_finished_reneg_resume_12> ::= <req_finished_reneg_12> <state_12_connected>
<rep_reneg_flight_12> ::= <Server:sr_enc_sh12r> <Server:sr_enc_cert12r> <Server:sr_enc_ske12r> <Server:sr_enc_shd12r>
<rep_reneg_flight_cr_12> ::= <Server:sr_enc_sh12r> <Server:sr_enc_cert12r> <Server:sr_enc_ske12r> <Server:sr_enc_cr12r> <Server:sr_enc_shd12r>
<state_12_reneg_kx> ::= <unsol_enc_12>* (<ex_kex_reneg_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_kex_reneg_12> ::= <req_kex_reneg_12> <state_12_reneg_ccs>
<req_kex_reneg_12> ::= <Client:cke_reneg_record_12>
<state_12_reneg_kx_cr> ::= <unsol_enc_12>* (<ex_kex_reneg_cr_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_kex_reneg_cr_12> ::= <req_kex_reneg_cr_12> <state_12_reneg_ccs>
<req_kex_reneg_cr_12> ::= <Client:client_certificate_empty_reneg_record_12> <Client:cke_reneg_record_12>
<state_12_reneg_ccs> ::= <unsol_enc_12>* (<ex_ccs_reneg_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_ccs_reneg_12> ::= <req_ccs_reneg_12> <state_12_reneg_fin>
<req_ccs_reneg_12> ::= <Client:client_ccs_reneg_record_12>
<state_12_reneg_fin> ::= <unsol_enc_12>* (<ex_finished_reneg_12> | <ex_close_notify_12f> | <rep_closing_12e>)
<ex_finished_reneg_12> ::= <req_finished_reneg_12> <rep_kex_reneg_12>
<req_finished_reneg_12> ::= <Client:finished_record_12>
<rep_kex_reneg_12> ::= (<Server:sr_enc_ccs_12r> <Server:sr_enc_finished_12> <state_12_connected> | <rep_closing_12>)
# RFC 5746 3.7: a renegotiation ClientHello with the SCSV, without renegotiation_info, or with a renegotiated_connection that is not
# the saved client_verify_data: the server MUST abort the handshake (= send a fatal handshake_failure alert and close, RFC 5746 3.4)
<ex_renegotiation_bad_12> ::= <req_renegotiation_bad_12> <rep_renegotiation_bad_12>
<req_renegotiation_bad_12> ::= <TimerControl:app_timer_start> <Client:renegotiation_bad_ch_record_12>
# a server that does not renegotiate at all may refuse with a warning no_renegotiation instead (RFC 5246 7.2.2) and stay connected
<rep_renegotiation_bad_12> ::= <rep_renegotiation_12>
<ex_close_notify_12c> ::= <req_close_notify_12c> (<rep_closure_12> | <rep_closure_unanswered>)                     # RFC 5246 7.2.1  # [PFB-TLS-T10] see README.md
<req_close_notify_12c> ::= <Client:enc_close_notify_record_12>
<rep_closure_12> ::= <Server:sr_enc_alert_12>+ <Server:sr_connection_closed>       # RFC 5246 7.2.1 (C160): close_notify (or an error alert) precedes the close
<ex_garbage_record_12> ::= <req_garbage_record_12> <rep_bad_record_mac_12>           # RFC 5246 6.2.3.3: bad_record_mac
# RFC 5246 6.2.3.3 / 7.2.2: a record that does not decrypt "MUST be answered with a fatal bad_record_mac alert" (the alert is protected, the server then closes)
<rep_bad_record_mac_12> ::= <Server:sr_enc_alert_bad_record_mac_12> <Server:sr_connection_closed>?      # exactly one fatal bad_record_mac alert (final decision, C199/C203)
<req_garbage_record_12> ::= <Client:garbage_record_12>
<ex_cbc_bad_padding_12> ::= <req_cbc_bad_padding_12> <rep_bad_record_mac_12>              # RFC 5246 6.2.3.2, 7.2.2 (C195, C203)
<req_cbc_bad_padding_12> ::= <Client:cbc_bad_padding_record_12>
<ex_cbc_bad_length_12> ::= <req_cbc_bad_length_12> <rep_bad_record_mac_12>                # RFC 5246 6.2.3.2, 7.2.2 (C196, C203)
<req_cbc_bad_length_12> ::= <Client:cbc_bad_length_record_12>
<ex_cbc_bad_mac_12> ::= <req_cbc_bad_mac_12> <rep_bad_record_mac_12>                    # RFC 5246 6.2.3.2, 7.2.2 / RFC 7366 3 (F109): a CBC record with a correct padding and a wrong MAC: bad_record_mac
<req_cbc_bad_mac_12> ::= <Client:cbc_bad_mac_record_12>
# RFC 6066 4 (C256, F94, final decisions): after max_fragment_length was negotiated no fragment larger than the negotiated length (512, 1024, 2048, 4096) is sent: an application_data record of 4200 octets
# breaks it; the receiver MUST send a fatal record_overflow alert (a server that did not negotiate the extension may answer the data: every reply of <rep_app_data_12> is accepted, the audits
# "mfl_overflow" / "closing" / "reneg_silence" demand the record_overflow alert and no data only once the ServerHello showed the negotiated length)
<ex_mfl_overflow_12> ::= <req_mfl_overflow_12> <rep_app_data_12>
<req_mfl_overflow_12> ::= <TimerControl:app_timer_start> <Client:mfl_overflow_record_12>
<mfl_overflow_record_12> ::= <sent_rec_hdr_app12> <enc_mfl12>
<enc_mfl12> ::= rb'[\x00-\xff]+' := protect12_app(<inner_mfl12>)
<inner_mfl12> ::= rb'[\x20-\x7e]{4800}'      # the audits "mfl_overflow"/"closing" demand record_overflow only once the layer saw the server's echo of max_fragment_length


# ---- TLS 1.3 handshake, client side after the server flight (RFC 9846 A.1: WAIT_FINISHED -> CONNECTED)
<state_13_client_finished> ::= (<ex_client_finished_13> | <ex_user_canceled_hs_13> | <ex_client_finished_bad_13> | <ex_client_finished_trailing_13> | <ex_early_key_update_13> | <ex_bad_ccs_13> | <ex_protected_ccs_13> | <ex_early_app_data_13> | <ex_unrequested_cert_13> | <ex_fatal_alert_hs_13> | <rep_13_closing>)
# RFC 9846 2 "application_data ... only after Finished" (C174): no reaction is mandatory (6.2: unexpected_message should never be observed): an alert and the close, the close, or silence (the server goes on waiting for the Finished)
# RFC 9846 6.1 (F13): user_canceled (warning) sent in the handshake, before the client Finished; the spec requires no particular reaction (it may be ignored, or the server closes)
<ex_user_canceled_hs_13> ::= <req_user_canceled_hs_13> (<TimerEvent:ku_timer_expired> <Client:enc_close_notify_record_13> <rep_closing_late_13> | <rep_user_canceled_hs_13_closing>)      # RFC 9846 6.1: user_canceled MUST be followed by close_notify
<req_user_canceled_hs_13> ::= <TimerControl:ku_timer_start> <Client:user_canceled_record_13>
<rep_user_canceled_hs_13_closing> ::= (<sr_enc_alert_g> <Server:sr_connection_closed>? | <Server:sr_alert> <Server:sr_connection_closed>? | <Server:sr_connection_closed>)
<ex_early_app_data_13> ::= <req_early_app_data_13> <rep_early_app_data_13>
<req_early_app_data_13> ::= <TimerControl:app_timer_start> <Client:app_data_record_13>
<rep_early_app_data_13> ::= (<sr_enc_alert_g> <Server:sr_connection_closed>? | <Server:sr_alert> <Server:sr_connection_closed>? | <Server:sr_connection_closed> | <TimerEvent:app_timer_expired> <state_13_client_finished>)
# RFC 9846 4.4.2.4 / 4.5.1 (C94): a Certificate when the server sent no CertificateRequest (and Finished without Certificate after one, in <state_13_client_finished_cert>): every reply is accepted
<ex_unrequested_cert_13> ::= <req_unrequested_cert_13> (<Client:client_finished_record_13> <state_13_connected> | <rep_unexpected_message_hs_13>)  # [PFB-TLS-C1] see README.md
<req_unrequested_cert_13> ::= <Client:client_ccs_record>? <Client:client_certificate_empty_record_13>  # [PFB-TLS-C1] see README.md
<ex_fatal_alert_hs_13> ::= <req_fatal_alert_hs_13> <rep_closing_late_13>
<req_fatal_alert_hs_13> ::= <Client:fatal_alert_record_13>
# RFC 9846 5 "An implementation which receives any other change_cipher_spec value or which receives a protected change_cipher_spec record MUST abort the handshake with an "unexpected_message" alert" (C137)
<ex_bad_ccs_13> ::= <req_bad_ccs_13> (<rep_unexpected_message_hs_13> | <rep_bad_ccs_illegal_parameter_13>)  # [PFB-TLS-T6] see README.md
<req_bad_ccs_13> ::= <Client:client_ccs_bad_record>
<ex_protected_ccs_13> ::= <req_protected_ccs_13> <rep_unexpected_message_hs_13>
<req_protected_ccs_13> ::= <Client:client_ccs_protected_record_13>
# RFC 9846 4.6.3 "Implementations that receive a KeyUpdate message prior to receiving a Finished message MUST terminate the connection with an unexpected_message alert": a KeyUpdate before the client's Finished is an unexpected message (C131)
<ex_early_key_update_13> ::= <req_early_key_update_13> <rep_unexpected_message_hs_13>
<req_early_key_update_13> ::= <Client:client_ccs_record>? <Client:key_update_not_requested_record_13>
<rep_unexpected_message_hs_13> ::= (<Server:sr_enc_alert_unexpected_message> | <Server:sr_alert_unexpected_message>) <Server:sr_connection_closed>?
<rep_bad_ccs_illegal_parameter_13> ::= <Server:sr_enc_alert_illegal_parameter> <Server:sr_connection_closed>?  # [PFB-TLS-T6] see README.md
# RFC 9846 4.4.4 / 4.5.3 (C119): a Finished whose verify_data is wrong: "the receiver MUST terminate the handshake with a "decrypt_error" alert" (protected, or plaintext when the server could not protect it)
# RFC 9846 5.1 (C140): "Implementations MUST verify that all messages immediately preceding a key change align with a record boundary; if not, then they MUST terminate the connection with an unexpected_message alert":
# the client Finished is followed in the same record by the start of a further handshake message (an incomplete KeyUpdate header); only the fatal unexpected_message alert (plain or protected) is accepted, with an optional close
<ex_client_finished_trailing_13> ::= <req_client_finished_trailing_13> <rep_key_change_boundary_13>
<req_client_finished_trailing_13> ::= <Client:client_ccs_record>? <Client:client_finished_trailing_record_13>
# RFC 9846 6.2: "terminate the connection with an X alert" = send alert X only if any alert is sent (SHOULD), the mandatory reaction is the close: a bare close is accepted, the alert is an optional extra (final decision)
<rep_key_change_boundary_13> ::= <unsolicited_13>* (<Server:sr_enc_alert_unexpected_message> | <Server:sr_alert_unexpected_message>)? <Server:sr_connection_closed>
<ex_client_finished_bad_13> ::= <req_client_finished_bad_13> <rep_decrypt_error_13>
<rep_decrypt_error_13> ::= <unsolicited_13>* (<Server:sr_enc_alert_decrypt_error> | <Server:sr_alert_decrypt_error>) <Server:sr_connection_closed>?
<sr_enc_alert_decrypt_error> ::= <rec_hdr_enc> <enc_alert_de>
<enc_alert_de> ::= <rbody_last> := protect(<inner_alert_de>)
<inner_alert_de> ::= <alert_level_fatal> <alert_desc_decrypt_error> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_de>)
<sr_alert_decrypt_error> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_decrypt_error>
<req_client_finished_bad_13> ::= <Client:client_ccs_record>? <Client:client_finished_bad_record_13>
<ex_client_finished_13> ::= <req_client_finished_13> <state_13_connected>
<req_client_finished_13> ::= <Client:client_ccs_record>? <Client:client_finished_record_13>
# the server asked for a client certificate: the client answers with an empty Certificate (RFC 9846 4.4.2.4), then Finished
<state_13_client_finished_cert> ::= (<ex_user_canceled_hs_13> | <ex_client_certificate_empty_13> | <ex_client_certificate_finished_13> | <ex_client_certificate_auth_13> | <ex_client_certificate_badscheme_13> | <ex_client_certificate_bad_cv_13> | <ex_missing_cert_13> | <ex_fatal_alert_cert_13> | <rep_13_closing>)
# RFC 9846 4.5.1: a client that was asked for a certificate MUST send a Certificate message; a Finished instead is an unexpected message the server aborts on (A.2)
<ex_missing_cert_13> ::= <req_missing_cert_13> <unsolicited_13>* (<TimerEvent:app_timer_expired> <state_13_connected> | <rep_13_closing>)      # C94 final decision: the spec makes no reaction mandatory: every reply is accepted
<req_missing_cert_13> ::= <TimerControl:app_timer_start> <Client:client_ccs_record>? <Client:client_finished_record_13>
<ex_fatal_alert_cert_13> ::= <req_fatal_alert_cert_13> <rep_closing_late_13>
<req_fatal_alert_cert_13> ::= <Client:fatal_alert_record_13>
# a server may answer an empty Certificate with a fatal certificate_required alert right away (RFC 9846 4.4.2.4), so the Finished is a request of its own
# RFC 9846 4.4.2, 4.4.3: the client answers the CertificateRequest with its certificate and a CertificateVerify (no server trusts the certificate; they accept it)
<ex_client_certificate_bad_cv_13> ::= <req_client_certificate_bad_cv_13> <rep_13_closing>
<req_client_certificate_bad_cv_13> ::= <Client:client_ccs_record>? <Client:client_certificate_auth_record_13> <Client:client_certificate_verify_bad_record_13>
<ex_client_certificate_auth_13> ::= <req_client_certificate_auth_13> <rep_client_certificate_empty_13>
# RFC 9846 4.4.3 (C116): a CertificateVerify whose scheme is not in the signature_algorithms of the CertificateRequest: no reaction is mandatory, every reply is accepted
<ex_client_certificate_badscheme_13> ::= <req_client_certificate_badscheme_13> <rep_client_certificate_empty_13>
<req_client_certificate_badscheme_13> ::= <Client:client_ccs_record>? <Client:client_certificate_auth_record_13> <Client:client_certificate_verify_badscheme_record_13>
<req_client_certificate_auth_13> ::= <Client:client_ccs_record>? <Client:client_certificate_auth_record_13> <Client:client_certificate_verify_record_13>
<ex_client_certificate_empty_13> ::= <req_client_certificate_empty_13> <rep_client_certificate_empty_13>
<rep_client_certificate_empty_13> ::= (<state_13_client_finished_after_cert> | <rep_13_closing>)
<state_13_client_finished_after_cert> ::= (<req_client_finished_after_cert_13> <state_13_connected> | <req_client_finished_bad_after_cert_13> <rep_decrypt_error_13>)      # RFC 9846 4.4.4: a wrong verify_data: decrypt_error and close
<req_client_finished_bad_after_cert_13> ::= <Client:client_finished_bad_record_13>
<req_client_certificate_empty_13> ::= <Client:client_ccs_record>? <Client:client_certificate_empty_record_13>
<req_client_finished_after_cert_13> ::= <Client:client_finished_record_13>
# RFC 9846 5.1: the client's empty Certificate and its Finished coalesced into one protected record (the verify_data covers the Certificate: finished_verify_data_cert)
<ex_client_certificate_finished_13> ::= <req_client_certificate_finished_13> <state_13_connected>
<req_client_certificate_finished_13> ::= <Client:client_ccs_record>? <Client:client_certificate_finished_record_13>

# ---- TLS 1.3 CONNECTED (RFC 9846 A.1): the server may send NewSessionTickets on its own initiative (RFC 9846 4.6.1)
<state_13_connected> ::= <unsolicited_13>* <connected_13>
# RFC 9846 4.6.1/4.6.3: NewSessionTicket and KeyUpdate at any time after the handshake. A server that renegotiates on its own initiative (Mbed TLS renegotiate=1) also sends a
# HelloRequest (RFC 5246 7.4.1.1) in a TLS 1.3 connection: accepted (the spec makes no requirement on the reaction), the client ignores it.
# RFC 9846 4.6.2: a server may request client authentication after the handshake (the client offered post_handshake_auth); the client answers Certificate (empty list: it declines) + Finished
<unsolicited_13> ::= (<Server:sr_enc_new_session_ticket> | <Server:sr_enc_new_session_tickets> | <Server:sr_enc_key_update> | <Server:sr_enc_key_update_req> <Client:key_update_not_requested_record_13> | <Server:sr_enc_hello_request_13> | <Server:sr_enc_certificate_request> (<Client:client_certificate_pha_record_13> <Client:client_finished_record_13> | <Client:client_certificate_auth_pha_record_13> <Client:client_certificate_verify_record_13> <Client:client_finished_record_13>) | <Server:sr_enc_post_run_k> | <Server:sr_enc_post_run_kreq> <Client:key_update_not_requested_record_13> | <Server:sr_enc_post_run_c> (<Client:client_certificate_pha_record_13> <Client:client_finished_record_13> | <Client:client_certificate_auth_pha_record_13> <Client:client_certificate_verify_record_13> <Client:client_finished_record_13>) | <Server:sr_enc_post_run_c_kreq> (<Client:client_certificate_pha_record_13> <Client:client_finished_record_13> | <Client:client_certificate_auth_pha_record_13> <Client:client_certificate_verify_record_13> <Client:client_finished_record_13>) <Client:key_update_not_requested_record_13>)
# RFC 9846 4.6.3: a KeyUpdate with update_requested: the receiver MUST send a KeyUpdate of its own (update_not_requested) before sending its next application data
<connected_13> ::= (<ex_app_data_13> | <ex_key_update_13> | <ex_key_update_noreply_13> | <ex_key_update_bad_13> | <ex_close_notify_13> | <ex_user_canceled_13> | <ex_garbage_record_13> | <ex_unknown_type_13> | <ex_empty_handshake_13> | <ex_zero_plaintext_13> | <ex_oversize_record_13> | <ex_warning_error_alert_13> | <ex_close_notify_fatal_13> | <ex_fatal_alert_13> | <ex_two_alerts_13> | <ex_big_inner_13> | <ex_client_hello_connected_13> | <ex_app_data_empty_13> | <ex_empty_alert_13> | <rep_13_closing>)
<ex_app_data_13> ::= <req_app_data_13> <rep_app_data_13>                              # RFC 9846 5
<req_app_data_13> ::= <TimerControl:app_timer_start> <unsolicited_13>* <Client:app_data_record_13>
# the server's tickets (gnutls) or HelloRequest (Mbed TLS) may arrive after the client's request: unsolicited messages open the reply, where a tested server sends them
<rep_app_data_13> ::= <unsolicited_13>* (<Server:sr_enc_app_data> (<TimerControl:app_timer_cancel> <state_13_connected> | <TimerEvent:app_timer_expired> <state_13_connected> | <rep_13_closing>) | <TimerEvent:app_timer_expired> <unsolicited_13>* (<connected_13> | <Server:sr_enc_app_data> <state_13_connected>) | <rep_13_closing>)
<ex_key_update_13> ::= <req_key_update_13> <rep_key_update_13>      # RFC 9846 4.6.3
<rep_key_update_13> ::= <Server:sr_enc_new_session_ticket>* (<Server:sr_enc_key_update_reply> <TimerControl:ku_timer_cancel> <state_13_connected> | <TimerEvent:ku_timer_expired> <state_13_connected_ku> | <rep_13_closing>)
# RFC 9846 4.7.3 (C134): "the sender MUST NOT send another update_requested before receiving a KeyUpdate from the peer": after the timer expired without a KeyUpdate of the server,
# the connected state offers no update_requested request (only application data, KeyUpdate without a request, closure), and application data keeps this state
<state_13_connected_ku> ::= <unsolicited_13>* <connected_13_ku>
<connected_13_ku> ::= (<ex_app_data_13_ku> | <ex_key_update_second_13> | <ex_key_update_noreply_13_ku> | <ex_close_notify_13> | <ex_fatal_alert_13> | <rep_13_closing>)
# RFC 9846 4.7.3 (C134): a second update_requested while the first one is unanswered: no reaction is mandatory, every reply is accepted
<ex_key_update_second_13> ::= <req_key_update_second_13> <rep_key_update_13>
<req_key_update_second_13> ::= <TimerControl:ku_timer_start> <unsolicited_13>* <Client:key_update_requested_record_13>
<ex_app_data_13_ku> ::= <req_app_data_13> <rep_app_data_13_ku>
<ex_key_update_noreply_13_ku> ::= <req_key_update_noreply_13> <state_13_connected_ku>
<rep_app_data_13_ku> ::= <unsolicited_13>* (<Server:sr_enc_app_data> (<TimerControl:app_timer_cancel> <state_13_connected_ku> | <TimerEvent:app_timer_expired> <state_13_connected_ku> | <rep_13_closing>) | <TimerEvent:app_timer_expired> <unsolicited_13>* (<connected_13_ku> | <Server:sr_enc_app_data> <state_13_connected_ku>) | <rep_13_closing>)
<req_key_update_13> ::= <TimerControl:ku_timer_start> <unsolicited_13>* <Client:key_update_requested_record_13>
<ex_key_update_noreply_13> ::= <req_key_update_noreply_13> <state_13_connected>
# RFC 9846 4.6.3: a request_update other than update_not_requested / update_requested: the receiver MUST terminate the connection with illegal_parameter
<ex_key_update_bad_13> ::= <req_key_update_bad_13> <rep_alert_illegal_parameter_13>
<req_key_update_bad_13> ::= <Client:key_update_bad_record_13>
# RFC 9846 4.6.3 makes illegal_parameter the reaction; which alert protects the connection's close is accepted as sent (C132 dispute: any protected alert, then the close)
# C132 / C146 disputes (final): RFC 9846 6.2 'SHOULD send an appropriate fatal alert and MUST close the connection': a bare close is as good as an alert
<rep_alert_illegal_parameter_13> ::= <unsolicited_13>* (<sr_enc_alert_g> <Server:sr_connection_closed>? | <Server:sr_connection_closed>)
<req_key_update_noreply_13> ::= <Client:key_update_not_requested_record_13>
<ex_close_notify_13> ::= <req_close_notify_13> (<rep_closure_13> | <unsolicited_13>* <rep_closure_unanswered>)                        # RFC 9846 6.1  # [PFB-TLS-T10] see README.md
# RFC 9846 6.1: a user_canceled alert (warning) MUST be followed by close_notify: two records, the second one closes the connection
# (GnuTLS closes the connection right after user_canceled: that reply is accepted too)
<ex_user_canceled_13> ::= <TimerControl:app_timer_start> <Client:user_canceled_record_13> (<TimerEvent:app_timer_expired> <Client:enc_close_notify_record_13> (<rep_closure_13> | <unsolicited_13>* <rep_closure_unanswered>) | <rep_closing_late_13>)  # [PFB-TLS-T10] see README.md
<req_close_notify_13> ::= <Client:enc_close_notify_record_13>
# RFC 9846 6.1 (C160): each party MUST send a close_notify before closing its write side unless it has already sent an error alert
<rep_closure_13> ::= <unsolicited_13>* (<Server:sr_enc_alert_close_notify> | <Server:sr_enc_alert_fatal13> | <sr_enc_alert_uc_cn>) <Server:sr_connection_closed>      # RFC 9846 6.1 (C160): close_notify or a fatal error alert, user_canceled only with the close_notify after it (C159)
# A record that fails decryption (RFC 9846 5.2: "MUST terminate the connection with a "bad_record_mac" alert").
<ex_garbage_record_13> ::= <req_garbage_record_13> <rep_bad_record_mac_13>
<req_garbage_record_13> ::= <Client:garbage_encrypted_record>
# RFC 9846 5 "Implementations MUST NOT send record types not defined in this document ... If a TLS implementation receives an unexpected record type, it MUST terminate the connection with an "unexpected_message" alert" (C138)
<ex_unknown_type_13> ::= <req_unknown_type_13> <rep_unexpected_message_13>
<req_unknown_type_13> ::= <Client:unknown_type_record>
# RFC 9846 5.1 "Implementations MUST NOT send zero-length fragments of Handshake types, even if those fragments contain padding" (C141): a protected handshake record without content
<ex_empty_handshake_13> ::= <req_empty_handshake_13> <rep_unexpected_message_13>
<req_empty_handshake_13> ::= <Client:client_empty_handshake_record_13>
# RFC 9846 5.4 "If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate the connection with an "unexpected_message" alert" (C156)
<ex_zero_plaintext_13> ::= <req_zero_plaintext_13> <rep_zero_plaintext_13>
# C156 final decision: the protected alert's description is not shown by the trace; any alert (protected or plain) and the close, or the close, is accepted
<rep_zero_plaintext_13> ::= <unsolicited_13>* (<sr_enc_alert_g> <Server:sr_connection_closed>? | <Server:sr_alert> <Server:sr_connection_closed>? | <Server:sr_connection_closed>)
<req_zero_plaintext_13> ::= <Client:client_zero_plaintext_record_13>
# RFC 9846 5.2 "An endpoint that receives a record from its peer with TLSCiphertext.length larger than 2^14 + 256 octets MUST terminate the connection with a "record_overflow" alert" (C147)
<ex_oversize_record_13> ::= <req_oversize_record_13> <rep_record_overflow_13>
<req_oversize_record_13> ::= <Client:oversize_protected_record>
<rep_record_overflow_13> ::= <unsolicited_13>* (<sr_enc_alert_g> <Server:sr_connection_closed>? | <Server:sr_alert_record_overflow> <Server:sr_connection_closed>? | <Server:sr_connection_closed>)      # C147 dispute (final): a protected record then the close is accepted
# RFC 9846 6.2 "All the alerts listed in Section 6.2 MUST be sent with AlertLevel=fatal and MUST be treated as error alerts when received regardless of the AlertLevel in the message" (C157):
# the receiver ends the connection (an optional alert, then the close; no application data)
<ex_warning_error_alert_13> ::= <req_warning_error_alert_13> <rep_error_alert_13>
<req_warning_error_alert_13> ::= <TimerControl:app_timer_start> <Client:warning_error_alert_record_13>
<ex_fatal_alert_13> ::= <req_fatal_alert_13> <rep_closing_late_13>
<req_fatal_alert_13> ::= <Client:fatal_alert_record_13>
# RFC 9846 5.1 (C142) / 5.4 (C155): no reaction is mandatory: an alert and the close, the close, or silence
<ex_two_alerts_13> ::= <req_two_alerts_13> <rep_error_alert_13>
<req_two_alerts_13> ::= <TimerControl:app_timer_start> <Client:two_alerts_record_13>
# RFC 9846 5.4: padding may fill the record up to 2^14 + 256 octets, so a long TLSInnerPlaintext is not an error (a server may answer the data or close)
# RFC 9846 4.1.2 / 6.2: "If a server receives a ClientHello at any other time, it MUST terminate the connection with an "unexpected_message" alert" (F1): a protected ClientHello in a connected session
<ex_client_hello_connected_13> ::= <req_client_hello_connected_13> <rep_unexpected_message_13>
<req_client_hello_connected_13> ::= <Client:client_hello_connected_record_13>
<client_hello_connected_record_13> ::= <sent_rec_hdr_enc> <enc_cch>
<enc_cch> ::= rb'[\x00-\xff]+' := protect(<inner_cch>)
<inner_cch> ::= <hs_cch> <inner_type_handshake> <inner_pad_sent>
<hs_cch> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_extensions_mti>
<ex_big_inner_13> ::= <req_big_inner_13> <rep_app_data_13>
<req_big_inner_13> ::= <TimerControl:app_timer_start> <Client:big_inner_record_13>
# RFC 9846 6.1 "close_notify ... AlertLevel=warning": a close_notify at level fatal; the spec makes no reaction mandatory ("can safely be ignored"): every reply is accepted (C158)
<ex_close_notify_fatal_13> ::= <req_close_notify_fatal_13> <state_13_connected>
<req_close_notify_fatal_13> ::= <Client:close_notify_fatal_record_13>
# RFC 9846 6: the receiver treats it as an error alert and allows no further data; it is not required to answer or to close (C157 dispute): silence is accepted through the timer
<rep_error_alert_13> ::= <unsolicited_13>* (<sr_enc_alert_g> <Server:sr_connection_closed> | <Server:sr_connection_closed> | <TimerEvent:app_timer_expired> <state_13_connected>)
<rep_unexpected_message_13> ::= <unsolicited_13>* (<Server:sr_enc_alert_unexpected_message> <Server:sr_connection_closed>? | <Server:sr_alert_unexpected_message> <Server:sr_connection_closed>? | <Server:sr_connection_closed>)      # RFC 9846 6.2: the alert is only a SHOULD; X is mandatory only if some alert is sent (C141/C154 disputes)
<rep_bad_record_mac_13> ::= <unsolicited_13>* <sr_enc_alert_g> <Server:sr_connection_closed>

# ---- After HelloRetryRequest (RFC 9846 4.1.4): the client sends a second ClientHello.
<state_hrr> ::= (<ex_client_hello_2_mod_random> | <ex_client_hello_2_mod_drop> | <ex_client_hello_2> | <ex_client_hello_2_ccs> | <ex_client_hello_2_bad_share> | <ex_client_hello_2_early_data> | <rep_closing_hrr>)
<ex_client_hello_2> ::= (<req_client_hello_2> <rep_hello_13>
                      | <req_client_hello_2> <rep_error>)
<req_client_hello_2> ::= <Client:client_hello_record_2>
# RFC 9846 D.4: a client may send a compatibility change_cipher_spec record before its second ClientHello (F27); the server ignores it
<ex_client_hello_2_ccs> ::= <req_client_hello_2_ccs> <rep_second_hello>
<req_client_hello_2_ccs> ::= <Client:client_ccs_record> <Client:client_hello_record_2>
<ex_client_hello_2_cookie_ccs> ::= <req_client_hello_2_cookie_ccs> <rep_second_hello>
<req_client_hello_2_cookie_ccs> ::= <Client:client_ccs_record> <Client:client_hello_record_2_cookie>
<ex_client_hello_2_cookie_only_ccs> ::= <req_client_hello_2_cookie_only_ccs> <rep_second_hello>
<req_client_hello_2_cookie_only_ccs> ::= <Client:client_ccs_record> <Client:client_hello_record_2_cookie_only>
<state_hrr_cookie> ::= (<ex_client_hello_2_mod_random_cookie> | <ex_client_hello_2_mod_drop_cookie> | <ex_client_hello_2_cookie> | <ex_client_hello_2_cookie_ccs> | <ex_client_hello_2_cookie_wrong> | <ex_client_hello_2_nocookie> | <rep_closing_hrr>)
<ex_client_hello_2_cookie> ::= (<req_client_hello_2_cookie> <rep_hello_13> | <req_client_hello_2_cookie> <rep_error>)
<req_client_hello_2_cookie> ::= <Client:client_hello_record_2_cookie>
<state_hrr_cookie_only> ::= (<ex_client_hello_2_mod_random_cookie_only> | <ex_client_hello_2_mod_drop_cookie_only> | <ex_client_hello_2_cookie_only> | <ex_client_hello_2_cookie_only_ccs> | <ex_client_hello_2_cookie_only_wrong> | <ex_client_hello_2_nocookie_only> | <rep_closing_hrr>)
<ex_client_hello_2_cookie_only> ::= (<req_client_hello_2_cookie_only> <rep_hello_13> | <req_client_hello_2_cookie_only> <rep_error>)
<req_client_hello_2_cookie_only> ::= <Client:client_hello_record_2_cookie_only>
# the server may close or abort instead of waiting for the second ClientHello (an alert written out in both forms: an optional alert here confuses the grammar walk of Fandango)
<rep_closing_hrr> ::= (<Server:sr_alert> <Server:sr_connection_closed> | <Server:sr_connection_closed>)
# a server answers a second ClientHello with a ServerHello flight or an error (a second HelloRetryRequest is not allowed, RFC 9846 4.1.4)
<rep_second_hello> ::= (<rep_hello_13> | <rep_error>)
# second ClientHellos that break a requirement; no reaction is mandatory for the cookie (RFC 9846 4.2.2: its content is the server's business), a key_share of another group than the
# selected one (RFC 9846 4.1.2) and early_data in a second ClientHello (RFC 9846 4.2.10) are answered by whatever a server may send
<ex_client_hello_2_bad_share> ::= <req_client_hello_2_bad_share> <rep_second_hello>
<req_client_hello_2_bad_share> ::= <Client:client_hello_record_2_bad_share>
<ex_client_hello_2_early_data> ::= <req_client_hello_2_early_data> <rep_second_hello>
<req_client_hello_2_early_data> ::= <Client:client_hello_record_2_early_data>
# RFC 9846 4.2.2 "the client MUST copy the contents of the extension received in the HelloRetryRequest into a cookie extension" (F30): a second ClientHello without the cookie
<ex_client_hello_2_nocookie> ::= <req_client_hello_2_nocookie> <rep_second_hello>
<req_client_hello_2_nocookie> ::= <Client:client_hello_record_2>
<ex_client_hello_2_nocookie_only> ::= <req_client_hello_2_nocookie_only> <rep_second_hello>
<req_client_hello_2_nocookie_only> ::= <Client:client_hello_record_2>
<ex_client_hello_2_cookie_wrong> ::= <req_client_hello_2_cookie_wrong> <rep_second_hello>
<req_client_hello_2_cookie_wrong> ::= <Client:client_hello_record_2_cookie_wrong>
<ex_client_hello_2_cookie_only_wrong> ::= <req_client_hello_2_cookie_only_wrong> <rep_second_hello>
<req_client_hello_2_cookie_only_wrong> ::= <Client:client_hello_record_2_cookie_only_wrong>

# ======================================================================================================================
# RECORD LAYER (RFC 5246 6.2.1, RFC 9846 5.1)
# ======================================================================================================================
<ct_change_cipher_spec> ::= b'\x14'       # RFC 5246 6.2.1 / RFC 9846 5.1
<ct_alert> ::= b'\x15'
<ct_handshake> ::= b'\x16'
<ct_application_data> ::= b'\x17'
<rec_version> ::= <ver_ssl3> | <ver_tls10> | <ver_tls12> | <ver_rec_other>     # legacy_record_version, RFC 9846 5.1; RFC 7568 3 (C354): servers MUST accept any {03,XX} as the record version of a ClientHello, {03,00} included
<ver_rec_other> ::= b'\x03' rb'[\x02\x04-\xff]'
<rec_version_any> ::= b'\x03' <byte>                         # received: ignored by receivers (RFC 9846 5.1), at least 0x0300 (RFC 9846 E.5)
<rec_len> ::= <byte>{2}                                      # RFC 5246 6.2.1: length of the fragment
<rec_hdr_hs> ::= <ct_handshake> <rec_version_any> <rec_len>
<sent_rec_hdr_hs> ::= <ct_handshake> <rec_version> <rec_len>
<sent_rec_hdr_hs2> ::= <ct_handshake> <ver_tls12> <rec_len>      # RFC 9846 5.1: a second ClientHello has version 0x0303
<rec_hdr_alert> ::= <ct_alert> <rec_version_any> <rec_len>
<sent_rec_hdr_alert> ::= <ct_alert> <ver_tls12> <rec_len>
<rec_hdr_ccs> ::= <ct_change_cipher_spec> <rec_version_any> <rec_len>

# Versions (RFC 5246 appendix A.1, RFC 9846 4.2.1)
<ver_tls10> ::= b'\x03\x01'
<ver_tls11> ::= b'\x03\x02'
<ver_tls12> ::= b'\x03\x03'
<ver_tls13> ::= b'\x03\x04'

# ---- Vector lengths (RFC 5246 4.3, RFC 9846 3.4): a length-prefixed vector is a nonterminal that starts with <vlenN>
<vlen8> ::= <byte>
<vlen16> ::= <byte>{2}
<vlen24> ::= b'\x00' <byte>{2}
<olen8> ::= <byte>
<olen16> ::= <byte>{2}
<olen24> ::= b'\x00' <byte>{2}
<opaque8> ::= <olen8> <blk64>{(n_(<olen8>)) // 64} <octet>{(n_(<olen8>)) % 64}                    # opaque x<0..2^8-1>
<opaque16> ::= <olen16> <blk64>{(n_(<olen16>)) // 64} <octet>{(n_(<olen16>)) % 64}                 # opaque x<0..2^16-1>
<opaque24> ::= <olen24> <blk64>{(n_(<olen24>)) // 64} <octet>{(n_(<olen24>)) % 64}                 # opaque x<0..2^24-1>
<opaque8_nonempty> ::= <olen8_nz> <blk64>{(n_(<olen8_nz>)) // 64} <octet>{(n_(<olen8_nz>)) % 64}
<olen8_nz> ::= rb'[\x01-\xff]'
<random32> ::= rb'[\x00-\xff]{32}'                                    # RFC 5246 7.4.1.2 Random / RFC 9846 4.2.1

# ======================================================================================================================
# HANDSHAKE MESSAGE HEADERS (RFC 5246 7.4, RFC 9846 4)
# ======================================================================================================================
<ht_hello_request> ::= b'\x00'              # RFC 5246 7.4.1.1
<ht_client_hello> ::= b'\x01'               # RFC 5246 7.4.1.2 / RFC 9846 4.2.2
<ht_server_hello> ::= b'\x02'               # RFC 5246 7.4.1.3 / RFC 9846 4.2.3
<ht_new_session_ticket> ::= b'\x04'         # RFC 5077 3.3 / RFC 9846 4.7.1
# TODO: EndOfEarlyData (RFC 9846 4.6), early application data (RFC 9846 2.3, 4.2.10) and the state WAIT_EOED (RFC 9846 A.2) are not sent: they need an accepted early_data extension in the server's EncryptedExtensions,
# which needs a PSK that the server knows; the test setup can provide none (the driver restarts the server before every session, no ticket or external PSK is known), so only the offers and the refusals of
# <ch13_exts_b_psk> are reachable (todo reason 6). With such a PSK the flow would be: ClientHello(pre_shared_key, early_data) -> ServerHello, EncryptedExtensions(early_data), Finished -> early application data under the
# client_early_traffic_secret -> EndOfEarlyData under that key -> Finished under the handshake traffic key.
<ht_end_of_early_data> ::= b'\x05'          # RFC 9846 4.6
<ht_encrypted_extensions> ::= b'\x08'       # RFC 9846 4.4.1
<ht_certificate> ::= b'\x0b'                # RFC 5246 7.4.2 / RFC 9846 4.4.2
<ht_server_key_exchange> ::= b'\x0c'        # RFC 5246 7.4.3
<ht_certificate_request> ::= b'\x0d'        # RFC 5246 7.4.4
<ht_server_hello_done> ::= b'\x0e'          # RFC 5246 7.4.5
<ht_certificate_verify> ::= b'\x0f'         # RFC 5246 7.4.8 / RFC 9846 4.4.3
<ht_client_key_exchange> ::= b'\x10'        # RFC 5246 7.4.7
<ht_finished> ::= b'\x14'                   # RFC 5246 7.4.9 / RFC 9846 4.4.4
<hs_len> ::= b'\x00' <byte>{2}              # uint24 length of the body (messages are far below 2^16 bytes)

# ======================================================================================================================
# CLIENT HELLO (RFC 5246 7.4.1.2, RFC 9846 4.2.2) -- sent
# ======================================================================================================================
<client_hello_record> ::= <sent_rec_hdr_hs> <hs_client_hello_13>
<hs_client_hello_13> ::= <ht_client_hello> <hs_len> <ch_body_13>
<client_hello_record_12> ::= <sent_rec_hdr_hs> <hs_client_hello_12>
<hs_client_hello_12> ::= <ht_client_hello> <hs_len> <ch_body_12_ecc>
<client_hello_record_12_scsv> ::= <sent_rec_hdr_hs> <hs_client_hello_12_scsv>
<hs_client_hello_12_scsv> ::= <ht_client_hello> <hs_len> <ch_body_12_scsv>
# the ClientHellos of the requests above
<bad_ch_ffdhe_suites_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_ffdhe_suites>
<hs_bad_ch_ffdhe_suites> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_ffdhe> <ch_compression_methods> <ch_extensions_12_ecc>
<bad_ch_rsa_suites_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_rsa_suites>
<hs_bad_ch_rsa_suites> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_rsa> <ch_compression_methods> <ch_extensions_12_ecc>
<bad_ch_sha1_signature_algorithms_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_sha1_signature_algorithms>
<hs_bad_ch_sha1_signature_algorithms> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_ecc> <ch_compression_methods> <ch_extensions_12_sha1>
<ch_extensions_12_sha1> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms_sha1> <ch_ext_renegotiation_info> <ch_ext_extended_master_secret>
<ch_ext_signature_algorithms_sha1> ::= <et_signature_algorithms> <ext_len> <sig_scheme_list_sha1>
<sig_scheme_list_sha1> ::= <vlen16> <sig_scheme_sha1>{1,2}
<sig_scheme_sha1> ::= <sig_rsa_pkcs1_sha1> | <sig_ecdsa_sha1>
<bad_ch_legacy_version_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_legacy_version>
<hs_bad_ch_legacy_version> ::= <ht_client_hello> <hs_len> <ver_tls11> <random32> <session_id_13> <ch_suites_13> <ch_compression_null> <ch_extensions_13>
<bad_ch_compression_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_compression>
# Only the compression rule is broken: the offer has suites, groups and signature algorithms every TLS 1.3 server must support
# (RFC 9846 9.1: TLS_AES_128_GCM_SHA256, secp256r1, rsa_pss_rsae_sha256 / ecdsa_secp256r1_sha256), so no other abort is mandatory.
<hs_bad_ch_compression> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <comp_deflate_only> <ch_extensions_mti>
<ch_suites_mti> ::= <vlen16> <cs_TLS_AES_128_GCM_SHA256>
<ch_extensions_mti> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256>
<ch_ext_groups_mti> ::= <et_supported_groups> <ext_len> <groups_mti>
<groups_mti> ::= <vlen16> <grp_secp256r1>
<ch_ext_sigalgs_mti> ::= <et_signature_algorithms> <ext_len> <sigalgs_mti>
<sigalgs_mti> ::= <vlen16> <sig_rsa_pss_rsae_sha256> <sig_ecdsa_secp256r1_sha256>
<ch_ext_supported_versions_mti> ::= <et_supported_versions> <ext_len> <sv_list_13>
<sv_list_13> ::= <vlen8> <ver_tls13>
<ch_ext_key_share_p256> ::= <et_key_share> <ext_len> <client_shares_p256>
# RFC 9846 4.3.11: pre_shared_key MUST be the last extension of a ClientHello; servers MUST fail the handshake with illegal_parameter otherwise.
# The extension carries a made-up identity and binder (the server has no such PSK); it comes first, all else is the mandatory offer.
<bad_ch_psk_not_last_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_psk_not_last>
<hs_bad_ch_psk_not_last> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_psk_first>
<ch_exts_psk_first> ::= <vlen16> <ch_ext_psk_fake> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256> <ch_ext_psk_key_exchange_modes>
<ch_ext_psk_fake> ::= <et_pre_shared_key> <ext_len> <psk_identities_fake> <psk_binders_fake>
<psk_identities_fake> ::= <vlen16> <psk_identity_fake>
<psk_identity_fake> ::= b'\x00\x10' <random16> <byte>{4}
<psk_binders_fake> ::= <vlen16> b'\x20' <random32>
<random16> ::= rb'[\x00-\xff]{16}'
# RFC 8422 5.1.2: a ec_point_formats extension without uncompressed, with a supported curve offered: the server MUST abort with illegal_parameter.
<bad_ch_ec_point_formats_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_ec_point_formats>
<bad_ch_mfl_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_mfl>
<hs_bad_ch_mfl> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_bad_mfl>
<ch_extensions_12_bad_mfl> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_mfl_bad> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_mfl_bad> ::= <et_max_fragment_length> <ext_len> <mfl_bad_code>
<mfl_bad_code> ::= b'\x00' | b'\x05' | b'\xff'
<hs_bad_ch_ec_point_formats> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_bad_ecpf>
<ch_suites_12_mti> ::= <vlen16> <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256>
<ch_extensions_12_bad_ecpf> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ecpf_bad> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
# RFC 5246 7.4.1.2: a server MUST check that the amount of data in the ClientHello precisely matches its format, else send decode_error.
<bad_ch_12_trailing_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_12_trailing>
<hs_bad_ch_12_trailing> ::= <ht_client_hello> <hs_len> <ch_body_12_ecc> <byte>
# RFC 9846 5.1: a record longer than 2^14 bytes: the receiver MUST terminate the connection with record_overflow.
<bad_record_overflow_record> ::= <ct_handshake> <ver_tls12> <overflow_len> <overflow_fragment>
<overflow_len> ::= b'\x40\x01'
<overflow_fragment> ::= rb'[\x00-\xff]{16385}'
<ch_ext_ecpf_bad> ::= <et_ec_point_formats> <ext_len> <ecpf_bad_list>
<ecpf_bad_list> ::= <vlen8> <ecpf_ansix962_compressed_prime>
<client_shares_p256> ::= <vlen16> <ks_secp256r1>
<comp_deflate_only> ::= <vlen8> <comp_deflate>
# ---- more ClientHellos that break one mandatory requirement each; everything else is the mandatory-to-implement offer
# RFC 9846 9.2: a ClientHello with supported_groups MUST also contain key_share; the server MUST abort with missing_extension.
<bad_ch_no_key_share_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_no_key_share>
<hs_bad_ch_no_key_share> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_no_key_share>
<ch_exts_no_key_share> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti>
# RFC 7568 3: SSL 3.0 MUST NOT be used; a hello with client_version {03,00} is answered with a protocol_version alert.
<bad_ch_ssl3_version_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_ssl3_version>
<hs_bad_ch_ssl3_version> ::= <ht_client_hello> <hs_len> <ver_ssl3> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_extensions_12_mti>
<ver_ssl3> ::= b'\x03\x00'
<ch_extensions_12_mti> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
# RFC 7465 2: clients MUST NOT offer RC4 suites (and servers MUST NOT select them): the offer has an RC4 suite next to the mandatory ones.
<bad_ch_rc4_suites_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_rc4_suites>
<hs_bad_ch_rc4_suites> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_12_rc4> <ch_compression_null> <ch_extensions_12_mti>
<ch_suites_12_rc4> ::= <vlen16> <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> <cs_rc4>
<cs_rc4> ::= <cs_TLS_ECDHE_RSA_WITH_RC4_128_SHA> | <cs_TLS_RSA_WITH_RC4_128_SHA>
<cs_TLS_ECDHE_RSA_WITH_RC4_128_SHA> ::= b'\xc0\x11'
<cs_TLS_RSA_WITH_RC4_128_SHA> ::= b'\x00\x05'
# TLS 1.2 ClientHellos with one broken requirement: a supported_groups list with a duplicate (RFC 8422 5.1.1 / RFC 9846 4.2.7), two
# host_name entries (RFC 6066 3), an empty ProtocolName (RFC 7301 3.1), encrypt_then_mac with data (RFC 7366 2), no signature_algorithms
# (RFC 9155 2), no null compression (RFC 5246 7.4.1.2).
<bad_ch_12_any_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_12_any>
<hs_bad_ch_12_any> ::= <ht_client_hello> <hs_len> <bad_ch_12_body>
<bad_ch_12_body> ::= (<ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_dup_groups>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_two_sni>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_empty_alpn>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_ccurl_data>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_etm_data>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_no_sigalgs>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <comp_deflate_only> <ch_extensions_12_mti>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_trunc_hmac>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_deprecated_sigalgs>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_sha1_first>
                    | <ch_legacy_version> <random32> <session_id> <ch_suites_12_mti> <ch_compression_null> <ch_exts_12_dup_ext>)
# RFC 5246 7.4.1.4: there MUST NOT be more than one extension of the same type; RFC 10015 / RFC 9325: static DH suites (DH_RSA, DH_DSS) are not offered
<ch_exts_12_dup_ext> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_suites_12_static_dh> ::= <vlen16> <cs_static_dh> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256>
<cs_static_dh> ::= <cs_TLS_DH_RSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_DH_RSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_DH_DSS_WITH_AES_128_GCM_SHA256> | <cs_TLS_DH_DSS_WITH_AES_256_GCM_SHA384>
<cs_TLS_DH_RSA_WITH_AES_128_GCM_SHA256> ::= b'\x00\xa0'      # RFC 5288 3
<cs_TLS_DH_RSA_WITH_AES_256_GCM_SHA384> ::= b'\x00\xa1'
<cs_TLS_DH_DSS_WITH_AES_128_GCM_SHA256> ::= b'\x00\xa4'
<cs_TLS_DH_DSS_WITH_AES_256_GCM_SHA384> ::= b'\x00\xa5'
# truncated_hmac (RFC 9846 E.5 / RFC 7366: MUST NOT be used), MD5 / SHA-224 / DSA / anonymous signature algorithms offered (RFC 9846 4.3.3, RFC 5246 7.4.1.4.1),
# SHA-1 listed before the other algorithms (RFC 9846 4.3.3)
# RFC 6066 5 (F95): client_certificate_url with extension_data (it SHALL be empty)
<ch_exts_12_ccurl_data> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_ccurl_data> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_ccurl_data> ::= <et_client_certificate_url> <ext_len> b'\x00'
<ch_exts_12_trunc_hmac> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_truncated_hmac> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_truncated_hmac> ::= <et_truncated_hmac> <ext_len>
<et_truncated_hmac> ::= b'\x00\x04'
<ch_exts_12_deprecated_sigalgs> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_deprecated> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_sigalgs_deprecated> ::= <et_signature_algorithms> <ext_len> <sigalgs_deprecated>
<sigalgs_deprecated> ::= <vlen16> <sig_rsa_pss_rsae_sha256> <sig_ecdsa_secp256r1_sha256> <sig_deprecated_pair>
<sig_deprecated_pair> ::= b'\x01\x01' | b'\x03\x03' | b'\x04\x02' | b'\x04\x00'
<ch_exts_12_sha1_first> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_sha1_first> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_sigalgs_sha1_first> ::= <et_signature_algorithms> <ext_len> <sigalgs_sha1_first>
<sigalgs_sha1_first> ::= <vlen16> <sig_sha1_pair> <sig_rsa_pss_rsae_sha256> <sig_ecdsa_secp256r1_sha256>
<sig_sha1_pair> ::= b'\x02\x01' | b'\x02\x03'
<ch_exts_12_dup_groups> ::= <vlen16> <ch_ext_groups_dup> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_groups_dup> ::= <et_supported_groups> <ext_len> <groups_dup>
<groups_dup> ::= <vlen16> <grp_secp256r1> <grp_secp256r1>
<ch_exts_12_two_sni> ::= <vlen16> <ch_ext_server_name_two> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_server_name_two> ::= <et_server_name> <ext_len> <server_name_list_two>
<server_name_list_two> ::= <vlen16> <server_name> <server_name>
<ch_exts_12_empty_alpn> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_alpn_empty> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_alpn_empty> ::= <et_alpn> <ext_len> <alpn_list_empty>
<alpn_list_empty> ::= <vlen16> <alpn_name_empty>
<alpn_name_empty> ::= <vlen8>
<ch_exts_12_etm_data> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_sigalgs_mti> <ch_ext_etm_data> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
<ch_ext_etm_data> ::= <et_encrypt_then_mac> <ext_len> <byte>
<ch_exts_12_no_sigalgs> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_ec_point_formats> <ch_ext_extended_master_secret> <ch_ext_renegotiation_info>
# TLS 1.3 ClientHellos with one broken requirement: two KeyShareEntry values for one group (RFC 9846 4.2.8), early_data without
# pre_shared_key (RFC 9846 4.2.10).
<bad_ch_13_any_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_13_any>
<hs_bad_ch_13_any> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_mti> <ch_compression_null> <bad_ch_13_exts>
<bad_ch_13_exts> ::= (<ch_exts_two_shares_same_group> | <ch_exts_early_data_no_psk> | <ch_exts_obsolete_group> | <ch_exts_sha1_first_13> | <ch_exts_bad_share_p256> | <ch_exts_dup_group_13> | <ch_exts_shares_wrong_order>)
# RFC 9846 4.3.8 (F36): key_share entries MUST appear in the order of supported_groups; here the groups are x25519, secp256r1 and the shares secp256r1, x25519
<ch_exts_shares_wrong_order> ::= <vlen16> <ch_ext_groups_x25519> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_swapped>
<ch_ext_key_share_swapped> ::= <et_key_share> <ext_len> <client_shares_swapped>
<client_shares_swapped> ::= <vlen16> <ks_secp256r1> <ks_x25519>
# RFC 9846 4.3.7 (C56): a named_group_list with a repeated group; no reaction is mandatory
<ch_exts_dup_group_13> ::= <vlen16> <ch_ext_groups_dup> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256>
# RFC 9846 7.4.2 (C162): an all-zero X25519 key_exchange: the receiver MUST abort
<bad_ch_zero_x25519_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_zero_x25519>
<hs_bad_ch_zero_x25519> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_bad_share_x25519>
<req_bad_ch_zero_x25519> ::= <Client:bad_ch_zero_x25519_record>
# key shares that are not valid public values: a P-256 point that is almost surely not on the curve (RFC 9846 4.2.8.2) and an all-zero X25519 value (RFC 7748 6.1)
<ch_exts_bad_share_p256> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256_bad>
<ch_ext_key_share_p256_bad> ::= <et_key_share> <ext_len> <client_shares_p256_bad>
<client_shares_p256_bad> ::= <vlen16> <ks_p256_bad>
<ks_p256_bad> ::= <grp_secp256r1> <kx_p256_bad>
<kx_p256_bad> ::= <vlen16> <ecpoint_p256_bad>
<ecpoint_p256_bad> ::= rb'[\x00-\xff]{65}' := gen_p256_bad_point()
<ch_exts_bad_share_x25519> ::= <vlen16> <ch_ext_groups_x25519> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_x25519_zero>
<ch_ext_groups_x25519> ::= <et_supported_groups> <ext_len> <groups_x25519_p256>
<groups_x25519_p256> ::= <vlen16> <grp_x25519> <grp_secp256r1>
<ch_ext_key_share_x25519_zero> ::= <et_key_share> <ext_len> <client_shares_x25519_zero>
<client_shares_x25519_zero> ::= <vlen16> <ks_x25519_zero>
<ks_x25519_zero> ::= <grp_x25519> <kx_x25519_zero>
<kx_x25519_zero> ::= <vlen16> rb'\x00{32}'
# an obsolete_RESERVED group (RFC 9846 B.3.1.4), SHA-1 listed before the other signature algorithms (RFC 9846 4.3.3)
<ch_exts_obsolete_group> ::= <vlen16> <ch_ext_groups_obsolete> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256>
<ch_ext_groups_obsolete> ::= <et_supported_groups> <ext_len> <groups_obsolete>
<groups_obsolete> ::= <vlen16> <grp_secp256r1> b'\x00\x01'
<ch_exts_sha1_first_13> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_sha1_first> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256>
<ch_exts_two_shares_same_group> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256_two>
<ch_ext_key_share_p256_two> ::= <et_key_share> <ext_len> <client_shares_p256_two>
<client_shares_p256_two> ::= <vlen16> <ks_p256_fixed> <ks_p256_fixed>
<ch_exts_early_data_no_psk> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256> <ch_ext_psk_key_exchange_modes> <ch_ext_early_data>
<ch_ext_early_data> ::= <et_early_data> <ext_len>
# RFC 9846 4.2.9: a ClientHello with pre_shared_key and without psk_key_exchange_modes (made-up identity and binder): servers MUST abort.
<bad_ch_psk_no_modes_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_psk_no_modes>
<hs_bad_ch_psk_no_modes> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_psk_no_modes>
<ch_exts_psk_no_modes> ::= <vlen16> <ch_ext_groups_mti> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256> <ch_ext_psk_fake>
<bad_ch_no_signature_algorithms_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_no_signature_algorithms>
<hs_bad_ch_no_signature_algorithms> ::= <ht_client_hello> <hs_len> <ch13_head> <ch_exts_no_sigalgs>
<ch_exts_no_sigalgs> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_supported_versions> <ch_ext_key_share> <ch_ext_extended_master_secret>   # RFC 7627 5.2 (C270): a ClientHello that can lead to TLS 1.2 carries extended_master_secret
<bad_ch_no_supported_groups_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_no_supported_groups>
<hs_bad_ch_no_supported_groups> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id_13> <ch_suites_mti> <ch_compression_null> <ch_exts_no_groups>
<ch_exts_no_groups> ::= <vlen16> <ch_ext_sigalgs_mti> <ch_ext_supported_versions_mti> <ch_ext_key_share_p256>
<bad_ch_duplicate_extension_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_duplicate_extension>
<hs_bad_ch_duplicate_extension> ::= <ht_client_hello> <hs_len> <ch13_head> <ch_exts_duplicate>
<ch_exts_duplicate> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_supported_groups> <ch_ext_signature_algorithms> <ch_ext_supported_versions> <ch_ext_key_share> <ch_ext_extended_master_secret>   # RFC 7627 5.2 (C270): a ClientHello that can lead to TLS 1.2 carries extended_master_secret
<bad_ch_key_share_group_record> ::= <sent_rec_hdr_hs> <hs_bad_ch_key_share_group>
<hs_bad_ch_key_share_group> ::= <ht_client_hello> <hs_len> <ch13_head> <ch_exts_unlisted_group>
<ch_exts_unlisted_group> ::= <vlen16> <ch_ext_groups_ffdhe_only> <ch_ext_signature_algorithms> <ch_ext_supported_versions> <ch_ext_key_share_x25519> <ch_ext_extended_master_secret>   # RFC 7627 5.2 (C270): a ClientHello that can lead to TLS 1.2 carries extended_master_secret
<ch_ext_groups_ffdhe_only> ::= <et_supported_groups> <ext_len> <groups_ffdhe_only>
<groups_ffdhe_only> ::= <vlen16> <grp_ffdhe2048>
<ch_ext_key_share_x25519> ::= <et_key_share> <ext_len> <client_shares_x25519>
<client_shares_x25519> ::= <vlen16> <ks_x25519>

# The second ClientHello after a HelloRetryRequest (RFC 9846 4.1.2): a TLS 1.3 ClientHello with one key_share entry of the
# group the HelloRetryRequest selected; early_data is not sent again.
<client_hello_record_2> ::= <sent_rec_hdr_hs2> <hs_client_hello_2>
<hs_client_hello_2> ::= <ht_client_hello> <hs_len> <ch_body_13_2>
<ch_body_13_2> ::= <ch1_copy_head> <ch_extensions_13_2>
# RFC 9846 4.2.2: the cookie of the HelloRetryRequest is copied into a cookie extension; without a key_share in the HelloRetryRequest
# the key_share of the first ClientHello stays unchanged
<client_hello_record_2_cookie> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_cookie>
<hs_client_hello_2_cookie> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_cookie>
<ch_extensions_13_2_cookie> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch_ext_cookie_2> <ch1_copy_exts_b>
<client_hello_record_2_cookie_only> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_cookie_only>
<hs_client_hello_2_cookie_only> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_cookie_only>
<ch_extensions_13_2_cookie_only> ::= <vlen16> <ch1_copy_exts_a> <ch1_copy_ks> <ch_ext_cookie_2> <ch1_copy_exts_b>
<ch1_copy_ks> ::= <octet>+ := ch1_part("<ch_ext_key_share>")
<ch_ext_cookie_2> ::= <et_cookie> <ext_len> <cookie_vec_2>
<cookie_vec_2> ::= <vlen16> <cookie_value>
<cookie_value> ::= rb'[\x00-\xff]+' := hrr_cookie()
<ch_extensions_13_2> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch1_copy_exts_b>
<client_hello_record_2_bad_share> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_bad_share>
<hs_client_hello_2_bad_share> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_bad_share>
<ch_extensions_13_2_bad_share> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2_bad> <ch1_copy_exts_b>
<ch_ext_key_share_2_bad> ::= <et_key_share> <ext_len> <client_shares_2_bad>
<client_shares_2_bad> ::= <vlen16> <ks2_group_bad> <ks2_vec_bad>
<ks2_group_bad> ::= <byte>{2} := hrr_other_group_bytes()
<ks2_vec_bad> ::= <vlen16> <ks2_kx_bad>
<ks2_kx_bad> ::= rb'[\x00-\xff]+' := gen_share_other_group()
<client_hello_record_2_early_data> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_early_data>
<hs_client_hello_2_early_data> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_early_data>
<ch_extensions_13_2_early_data> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch_ext_early_data> <ch1_copy_exts_b>
<client_hello_record_2_cookie_wrong> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_cookie_wrong>
<hs_client_hello_2_cookie_wrong> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_cookie_wrong>
<ch_extensions_13_2_cookie_wrong> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch_ext_cookie_wrong> <ch1_copy_exts_b>
<client_hello_record_2_cookie_only_wrong> ::= <sent_rec_hdr_hs2> <hs_client_hello_2_cookie_only_wrong>
<hs_client_hello_2_cookie_only_wrong> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_13_2_cookie_only_wrong>
<ch_extensions_13_2_cookie_only_wrong> ::= <vlen16> <ch1_copy_exts_a> <ch1_copy_ks> <ch_ext_cookie_wrong> <ch1_copy_exts_b>
<ch_ext_cookie_wrong> ::= <et_cookie> <ext_len> <cookie_vec_wrong>
# a cookie of 8 to 40 octets: the length prefix drives the number of octets (a variable-length regex here followed by <octet>* of the copied extensions made the parse ambiguous and Fandango searched 20-190 s for a message)
<cookie_vec_wrong> ::= <olen_cookie_wrong> <octet>{n_(<olen_cookie_wrong>)}
<olen_cookie_wrong> ::= b'\x00' rb'[\x08-\x28]'
# the parts of the first ClientHello the second one repeats byte for byte (RFC 9846 4.1.2), recorded when it was sent
<ch1_copy_head> ::= rb'[\x00-\xff]+' := ch1_part("<ch13_head>")
# RFC 9846 4.1.2 / 4.2.2 (F3): a second ClientHello that is not the first one "without modification" (a changed random, an extension other than early_data left out): the spec makes no reaction mandatory, every reply is accepted
<ch1_copy_head_random> ::= rb'[\x00-\xff]+' := ch1_part("<ch13_head_random>")
<client_hello_record_2_mod_random> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_random>
<hs_client_hello_record_2_mod_random> ::= <ht_client_hello> <hs_len> <ch1_copy_head_random> <ch_extensions_client_hello_record_2_mod_random>
<ch_extensions_client_hello_record_2_mod_random> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch1_copy_exts_b>
<ex_client_hello_2_mod_random> ::= <req_client_hello_2_mod_random> <rep_second_hello>
<req_client_hello_2_mod_random> ::= <Client:client_hello_record_2_mod_random>
<client_hello_record_2_mod_drop> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_drop>
<hs_client_hello_record_2_mod_drop> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_client_hello_record_2_mod_drop>
<ch_extensions_client_hello_record_2_mod_drop> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2>
<ex_client_hello_2_mod_drop> ::= <req_client_hello_2_mod_drop> <rep_second_hello>
<req_client_hello_2_mod_drop> ::= <Client:client_hello_record_2_mod_drop>
<client_hello_record_2_mod_random_cookie> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_random_cookie>
<hs_client_hello_record_2_mod_random_cookie> ::= <ht_client_hello> <hs_len> <ch1_copy_head_random> <ch_extensions_client_hello_record_2_mod_random_cookie>
<ch_extensions_client_hello_record_2_mod_random_cookie> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch_ext_cookie_2> <ch1_copy_exts_b>
<ex_client_hello_2_mod_random_cookie> ::= <req_client_hello_2_mod_random_cookie> <rep_second_hello>
<req_client_hello_2_mod_random_cookie> ::= <Client:client_hello_record_2_mod_random_cookie>
<client_hello_record_2_mod_drop_cookie> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_drop_cookie>
<hs_client_hello_record_2_mod_drop_cookie> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_client_hello_record_2_mod_drop_cookie>
<ch_extensions_client_hello_record_2_mod_drop_cookie> ::= <vlen16> <ch1_copy_exts_a> <ch_ext_key_share_2> <ch_ext_cookie_2>
<ex_client_hello_2_mod_drop_cookie> ::= <req_client_hello_2_mod_drop_cookie> <rep_second_hello>
<req_client_hello_2_mod_drop_cookie> ::= <Client:client_hello_record_2_mod_drop_cookie>
<client_hello_record_2_mod_random_cookie_only> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_random_cookie_only>
<hs_client_hello_record_2_mod_random_cookie_only> ::= <ht_client_hello> <hs_len> <ch1_copy_head_random> <ch_extensions_client_hello_record_2_mod_random_cookie_only>
<ch_extensions_client_hello_record_2_mod_random_cookie_only> ::= <vlen16> <ch1_copy_exts_a> <ch1_copy_ks> <ch_ext_cookie_2> <ch1_copy_exts_b>
<ex_client_hello_2_mod_random_cookie_only> ::= <req_client_hello_2_mod_random_cookie_only> <rep_second_hello>
<req_client_hello_2_mod_random_cookie_only> ::= <Client:client_hello_record_2_mod_random_cookie_only>
<client_hello_record_2_mod_drop_cookie_only> ::= <sent_rec_hdr_hs2> <hs_client_hello_record_2_mod_drop_cookie_only>
<hs_client_hello_record_2_mod_drop_cookie_only> ::= <ht_client_hello> <hs_len> <ch1_copy_head> <ch_extensions_client_hello_record_2_mod_drop_cookie_only>
<ch_extensions_client_hello_record_2_mod_drop_cookie_only> ::= <vlen16> <ch1_copy_exts_a> <ch1_copy_ks> <ch_ext_cookie_2>
<ex_client_hello_2_mod_drop_cookie_only> ::= <req_client_hello_2_mod_drop_cookie_only> <rep_second_hello>
<req_client_hello_2_mod_drop_cookie_only> ::= <Client:client_hello_record_2_mod_drop_cookie_only>
<ch1_copy_exts_a> ::= <octet>+ := ch1_part("<ch13_exts_a>")
<ch1_copy_exts_b> ::= <octet>* := ch1_part("<ch13_exts_b>")
<ch_ext_key_share_2> ::= <et_key_share> <ext_len> <client_shares_2>
<client_shares_2> ::= <vlen16> <key_share_entry_2>
# the one entry carries the group the HelloRetryRequest selected (RFC 9846 4.2.8, 4.1.2)
<key_share_entry_2> ::= <ks2_group> <ks2_vec>
<ks2_group> ::= <byte>{2} := hrr_group_bytes()
<ks2_vec> ::= <vlen16> <ks2_kx>
<ks2_kx> ::= rb'[\x00-\xff]+' := gen_share_hrr()
<ch_body_12_ecc> ::= <ch_legacy_version> <random32> <session_id> <ch_suites_12_ecc> <ch_compression_methods> <ch_extensions_12_ecc>
# TLS 1.2 offers: only ECDHE suites (RFC 10015 forbids offering RSA, FFDHE and static DH suites); secure renegotiation is signalled by
# an empty renegotiation_info extension (RFC 5746 3.4) or by the SCSV
<ch_body_12_scsv> ::= <ch_legacy_version> <random32> <session_id> <ch_suites_12_scsv> <ch_compression_methods> <ch_extensions_12_noreneg>
<ch_body_13> ::= <ch13_head> <ch_extensions_13>
<ch13_head> ::= <ch_legacy_version> <random32> <session_id_13> <ch_suites_13> <ch_compression_null>
# legacy_version: 0x0303 for TLS 1.2 and 1.3 (RFC 9846 4.2.2, C6)
<ch_legacy_version> ::= <ver_tls12>
# legacy_session_id <0..32>: empty, or 32 random bytes for compatibility mode (RFC 9846 4.2.2, D.4)
<session_id> ::= <sid_empty> | <sid_short> | <sid_full>
<session_id_13> ::= <sid_empty> | <sid_full>                   # RFC 9846 4.2.2: empty, or a new 32-byte value in compatibility mode (E.4)
<sid_empty> ::= b'\x00'
<sid_short> ::= <vlen8> <sid_octet>{1,31}                       # RFC 5246 7.4.1.2: SessionID<0..32>
<sid_octet> ::= rb'[\x00-\xff]'
<sid_full> ::= b'\x20' rb'[\x00-\xff]{32}'      # TODO: ids of earlier sessions are not sent (servers restart per session)

# Cipher suites (RFC 5246 A.5, RFC 9846 B.4 and the cipher-suite RFCs of refs/spec): each suite is an alternative.
# half of the offers carry the mandatory-to-implement pair (an ECDSA and an RSA suite) so that every server with either kind of certificate finds a suite
<ch_suites_12_ecc> ::= <vlen16> <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> <cipher_suite_12_ecc>{0,2} | <vlen16> <cipher_suite_12_ecc>{1,4} | <vlen16> <cipher_suite_12_legacy>{1,3} | <vlen16> <cipher_suite_12_ecdh>{1,2} <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> <cipher_suite_12_ecc>{0,2}      # F126 (RFC 8422 2, RFC 10015 2 "SHOULD NOT"): the static ECDH suites (one nonterminal per code, <cipher_suite_12_ecdh>) in a valid offer
# RFC 4279 2, RFC 5489 2: PSK suites only; the first form leads with the AES-128-GCM suite every server of the setup supports, the others offer suites alone so that the server has to select them
<ch_suites_psk> ::= <vlen16> <cs_TLS_PSK_WITH_AES_128_GCM_SHA256> <cipher_suite_psk>{0,3} | <vlen16> <cipher_suite_psk>{1,4} | <vlen16> <cipher_suite_psk_legacy>{1,3} | <vlen16> <cipher_suite_psk_ecdhe>{1,3}
<ch_suites_psk_scsv> ::= <vlen16> <cs_TLS_PSK_WITH_AES_128_GCM_SHA256> <cipher_suite_psk>{0,3} <cipher_suite_scsv> | <vlen16> <cipher_suite_psk>{1,4} <cipher_suite_scsv> | <vlen16> <cipher_suite_psk_legacy>{1,3} <cipher_suite_scsv> | <vlen16> <cipher_suite_psk_ecdhe>{1,3} <cipher_suite_scsv>
<cipher_suite_psk> ::= <cs_TLS_PSK_WITH_AES_128_CBC_SHA> | <cs_TLS_PSK_WITH_AES_256_CBC_SHA> | <cs_TLS_PSK_WITH_AES_128_CBC_SHA256> | <cs_TLS_PSK_WITH_AES_256_CBC_SHA384> | <cs_TLS_PSK_WITH_AES_128_GCM_SHA256> | <cs_TLS_PSK_WITH_AES_256_GCM_SHA384> | <cs_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_PSK_WITH_AES_128_CCM> | <cs_TLS_PSK_WITH_AES_256_CCM> | <cs_TLS_PSK_WITH_AES_128_CCM_8> | <cs_TLS_PSK_WITH_AES_256_CCM_8> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256>
<cipher_suite_psk_legacy> ::= <cs_TLS_PSK_WITH_AES_128_CBC_SHA> | <cs_TLS_PSK_WITH_AES_256_CBC_SHA> | <cs_TLS_PSK_WITH_AES_128_CBC_SHA256> | <cs_TLS_PSK_WITH_AES_256_CBC_SHA384> | <cs_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_PSK_WITH_AES_128_CCM> | <cs_TLS_PSK_WITH_AES_256_CCM> | <cs_TLS_PSK_WITH_AES_128_CCM_8> | <cs_TLS_PSK_WITH_AES_256_CCM_8> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256>
<cipher_suite_psk_ecdhe> ::= <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256> | <cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256>
<cs_TLS_PSK_WITH_AES_128_CBC_SHA> ::= b'\x00\x8c'
<cs_TLS_PSK_WITH_AES_256_CBC_SHA> ::= b'\x00\x8d'
<cs_TLS_PSK_WITH_AES_128_CBC_SHA256> ::= b'\x00\xae'
<cs_TLS_PSK_WITH_AES_256_CBC_SHA384> ::= b'\x00\xaf'
<cs_TLS_PSK_WITH_AES_128_GCM_SHA256> ::= b'\x00\xa8'
<cs_TLS_PSK_WITH_AES_256_GCM_SHA384> ::= b'\x00\xa9'
<cs_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256> ::= b'\xcc\xab'
<cs_TLS_PSK_WITH_AES_128_CCM> ::= b'\xc0\xa4'
<cs_TLS_PSK_WITH_AES_256_CCM> ::= b'\xc0\xa5'
<cs_TLS_PSK_WITH_AES_128_CCM_8> ::= b'\xc0\xa8'
<cs_TLS_PSK_WITH_AES_256_CCM_8> ::= b'\xc0\xa9'
<cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA> ::= b'\xc0\x35'
<cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA> ::= b'\xc0\x36'
<cs_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256> ::= b'\xc0\x37'
<cs_TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384> ::= b'\xc0\x38'
<cs_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256> ::= b'\xcc\xac'
<cs_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256> ::= b'\xd0\x01'
<cs_TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384> ::= b'\xd0\x02'
<cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256> ::= b'\xd0\x03'
<cs_TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256> ::= b'\xd0\x05'
<ch_extensions_psk> ::= <vlen16> <ch_ext_server_name>? <ch_ext_supported_groups> <ch_ext_ec_point_formats>? <ch_ext_alpn>? <ch_ext_encrypt_then_mac>? <ch_ext_extended_master_secret> <ch_ext_session_ticket>? <ch_ext_renegotiation_info>
<ch_extensions_psk_noreneg> ::= <vlen16> <ch_ext_server_name>? <ch_ext_supported_groups> <ch_ext_ec_point_formats>? <ch_ext_alpn>? <ch_ext_encrypt_then_mac>? <ch_ext_extended_master_secret> <ch_ext_session_ticket>?
<client_hello_record_psk> ::= <sent_rec_hdr_hs> <hs_client_hello_psk>
<hs_client_hello_psk> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_psk> <ch_compression_methods> <ch_extensions_psk>
<client_hello_record_psk_scsv> ::= <sent_rec_hdr_hs> <hs_client_hello_psk_scsv>
<hs_client_hello_psk_scsv> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <session_id> <ch_suites_psk_scsv> <ch_compression_methods> <ch_extensions_psk_noreneg>
<ch_suites_12_scsv> ::= <vlen16> <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> <cipher_suite_12_ecc>{0,2} <cipher_suite_scsv> | <vlen16> <cipher_suite_12_ecc>{1,4} <cipher_suite_scsv> | <vlen16> <cipher_suite_12_legacy>{1,3} <cipher_suite_scsv> | <vlen16> <cipher_suite_12_ecdh>{1,2} <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> <cipher_suite_scsv>
# offers that break RFC 10015 (each only in a ClientHello of its own): FFDHE suites, static RSA suites (and one ECDHE suite)
<ch_suites_12_ffdhe> ::= <vlen16> <cipher_suite_12_dhe>{1,3} <cipher_suite_12_ecc_aead>
<ch_suites_12_rsa> ::= <vlen16> <cipher_suite_12_rsa>{1,3} <cipher_suite_12_ecc_aead>
# RFC 5746 3.3: a hello that offers TLS 1.2 (the ECDHE suites) also carries the SCSV
<ch_suites_13> ::= <vlen16> <cs_TLS_AES_128_GCM_SHA256> <cipher_suite_13>{0,2} <cipher_suite_12_ecc>? <cipher_suite_scsv> | <vlen16> <cipher_suite_13>{1,3} <cipher_suite_12_ecc>? <cipher_suite_scsv>
<cipher_suite_13> ::= <cs_TLS_AES_128_GCM_SHA256> | <cs_TLS_AES_256_GCM_SHA384> | <cs_TLS_CHACHA20_POLY1305_SHA256> | <cs_TLS_AES_128_CCM_SHA256> | <cs_TLS_AES_128_CCM_8_SHA256>
<cipher_suite_12_ecc> ::= <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8>
# the ECDHE suites with CBC (RFC 5246 6.2.3.2, RFC 7366 encrypt-then-MAC) or CCM record protection, offered alone so that a server has to select one of them
<cipher_suite_12_legacy> ::= <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA> | <cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM> | <cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8> | <cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8>
<cipher_suite_12_ecc_aead> ::= <cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256>
<cipher_suite_12_dhe> ::= <cs_TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256> | <cs_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_DHE_RSA_WITH_AES_128_CBC_SHA> | <cs_TLS_DHE_RSA_WITH_AES_256_CBC_SHA> | <cs_TLS_DHE_RSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_DHE_RSA_WITH_AES_256_CBC_SHA256> | <cs_TLS_DHE_RSA_WITH_AES_128_CCM> | <cs_TLS_DHE_RSA_WITH_AES_256_CCM> | <cs_TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA> | <cs_TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA>
<cipher_suite_12_rsa> ::= <cs_TLS_RSA_WITH_AES_128_GCM_SHA256> | <cs_TLS_RSA_WITH_AES_256_GCM_SHA384> | <cs_TLS_RSA_WITH_AES_128_CBC_SHA> | <cs_TLS_RSA_WITH_AES_256_CBC_SHA> | <cs_TLS_RSA_WITH_AES_128_CBC_SHA256> | <cs_TLS_RSA_WITH_AES_256_CBC_SHA256> | <cs_TLS_RSA_WITH_AES_128_CCM> | <cs_TLS_RSA_WITH_AES_256_CCM> | <cs_TLS_RSA_WITH_CAMELLIA_128_CBC_SHA> | <cs_TLS_RSA_WITH_CAMELLIA_256_CBC_SHA>
<cipher_suite_scsv> ::= <cs_TLS_EMPTY_RENEGOTIATION_INFO_SCSV>
<cs_TLS_AES_128_GCM_SHA256> ::= b'\x13\x01'
<cs_TLS_AES_256_GCM_SHA384> ::= b'\x13\x02'
<cs_TLS_CHACHA20_POLY1305_SHA256> ::= b'\x13\x03'
<cs_TLS_AES_128_CCM_SHA256> ::= b'\x13\x04'
<cs_TLS_AES_128_CCM_8_SHA256> ::= b'\x13\x05'
<cs_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256> ::= b'\xc0\x2b'
<cs_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384> ::= b'\xc0\x2c'
<cs_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256> ::= b'\xc0\x2f'
<cs_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384> ::= b'\xc0\x30'
<cs_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256> ::= b'\xcc\xa9'
<cs_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256> ::= b'\xcc\xa8'
<cs_TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256> ::= b'\xcc\xaa'
<cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA> ::= b'\xc0\x09'
<cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA> ::= b'\xc0\x0a'
<cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA> ::= b'\xc0\x13'
<cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA> ::= b'\xc0\x14'
<cs_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256> ::= b'\xc0\x23'
<cs_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384> ::= b'\xc0\x24'
<cs_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256> ::= b'\xc0\x27'
<cs_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384> ::= b'\xc0\x28'
<cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM> ::= b'\xc0\xac'
<cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM> ::= b'\xc0\xad'
<cs_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8> ::= b'\xc0\xae'
<cs_TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8> ::= b'\xc0\xaf'
<cs_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256> ::= b'\x00\x9e'
<cs_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384> ::= b'\x00\x9f'
<cs_TLS_DHE_RSA_WITH_AES_128_CBC_SHA> ::= b'\x00\x33'
<cs_TLS_DHE_RSA_WITH_AES_256_CBC_SHA> ::= b'\x00\x39'
<cs_TLS_DHE_RSA_WITH_AES_128_CBC_SHA256> ::= b'\x00\x67'
<cs_TLS_DHE_RSA_WITH_AES_256_CBC_SHA256> ::= b'\x00\x6b'
<cs_TLS_DHE_RSA_WITH_AES_128_CCM> ::= b'\xc0\x9e'
<cs_TLS_DHE_RSA_WITH_AES_256_CCM> ::= b'\xc0\x9f'
<cs_TLS_RSA_WITH_AES_128_GCM_SHA256> ::= b'\x00\x9c'
<cs_TLS_RSA_WITH_AES_256_GCM_SHA384> ::= b'\x00\x9d'
<cs_TLS_RSA_WITH_AES_128_CBC_SHA> ::= b'\x00\x2f'
<cs_TLS_RSA_WITH_AES_256_CBC_SHA> ::= b'\x00\x35'
<cs_TLS_RSA_WITH_AES_128_CBC_SHA256> ::= b'\x00\x3c'
<cs_TLS_RSA_WITH_AES_256_CBC_SHA256> ::= b'\x00\x3d'
<cs_TLS_RSA_WITH_AES_128_CCM> ::= b'\xc0\x9c'
<cs_TLS_RSA_WITH_AES_256_CCM> ::= b'\xc0\x9d'
<cs_TLS_RSA_WITH_CAMELLIA_128_CBC_SHA> ::= b'\x00\x41'
<cs_TLS_RSA_WITH_CAMELLIA_256_CBC_SHA> ::= b'\x00\x84'
<cs_TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA> ::= b'\x00\x45'
<cs_TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA> ::= b'\x00\x88'
<cs_TLS_EMPTY_RENEGOTIATION_INFO_SCSV> ::= b'\x00\xff'
<cipher_suite_any> ::= <byte>{2}                              # received: any 2-byte value (chosen by the server)

# Compression methods (RFC 5246 6.2.2/7.4.1.2: null(0), RFC 9846 4.2.2: exactly one byte 0)
<ch_compression_methods> ::= <vlen8> <comp_null>          # valid ClientHellos offer only the null compression method (RFC 5246 7.4.1.2: null must be present); a hello that offers deflate only is <comp_deflate_only>
<ch_compression_null> ::= <vlen8> <comp_null>      # RFC 9846 4.2.2: exactly one byte 0
<comp_null> ::= b'\x00'
<comp_deflate> ::= b'\x01'
<comp_method_any> ::= <byte>

# Extensions block: fixed order, each type at most once (RFC 9846 4.2, C35).
<ch_extensions_12_ecc> ::= <vlen16> <ch_ext_server_name>? <ch_ext_status_request>? <ch_ext_client_certificate_url>? <ch_ext_trusted_ca_keys>? <ch_ext_supported_groups>? <ch_ext_ec_point_formats>? <ch_ext_signature_algorithms> <ch_ext_alpn>? <ch_ext_encrypt_then_mac>? <ch_ext_extended_master_secret> <ch_ext_session_ticket>? <ch_ext_max_fragment_length>? <ch_ext_renegotiation_info>
<ch_extensions_12_noreneg> ::= <vlen16> <ch_ext_server_name>? <ch_ext_status_request>? <ch_ext_client_certificate_url>? <ch_ext_trusted_ca_keys>? <ch_ext_supported_groups>? <ch_ext_ec_point_formats>? <ch_ext_signature_algorithms> <ch_ext_alpn>? <ch_ext_encrypt_then_mac>? <ch_ext_extended_master_secret> <ch_ext_session_ticket>? <ch_ext_max_fragment_length>?
# The TLS 1.3 offer: supported_versions + key_share + supported_groups + signature_algorithms (RFC 9846 9.2)
<ch_extensions_13> ::= <vlen16> (<ch13_gk_none> | <ch13_gk_x25519> | <ch13_gk_secp256r1> | <ch13_gk_secp384r1> | <ch13_gk_secp521r1> | <ch13_gk_x448> | <ch13_gk_ffdhe2048> | <ch13_gk_ffdhe3072> | <ch13_gk_ffdhe4096> | <ch13_gk_ffdhe6144> | <ch13_gk_ffdhe8192> | <ch13_gk_x25519_secp256r1> | <ch13_gk_x25519_secp384r1> | <ch13_gk_x25519_secp521r1> | <ch13_gk_x25519_x448> | <ch13_gk_x25519_ffdhe2048> | <ch13_gk_x25519_ffdhe3072> | <ch13_gk_x25519_ffdhe4096> | <ch13_gk_x25519_ffdhe6144> | <ch13_gk_x25519_ffdhe8192> | <ch13_gk_secp256r1_secp384r1> | <ch13_gk_secp256r1_secp521r1> | <ch13_gk_secp256r1_x448> | <ch13_gk_secp256r1_ffdhe2048> | <ch13_gk_secp256r1_ffdhe3072> | <ch13_gk_secp256r1_ffdhe4096> | <ch13_gk_secp256r1_ffdhe6144> | <ch13_gk_secp256r1_ffdhe8192> | <ch13_gk_secp384r1_secp521r1> | <ch13_gk_secp384r1_x448> | <ch13_gk_secp384r1_ffdhe2048> | <ch13_gk_secp384r1_ffdhe3072> | <ch13_gk_secp384r1_ffdhe4096> | <ch13_gk_secp384r1_ffdhe6144> | <ch13_gk_secp384r1_ffdhe8192> | <ch13_gk_secp521r1_x448> | <ch13_gk_secp521r1_ffdhe2048> | <ch13_gk_secp521r1_ffdhe3072> | <ch13_gk_secp521r1_ffdhe4096> | <ch13_gk_secp521r1_ffdhe6144> | <ch13_gk_secp521r1_ffdhe8192> | <ch13_gk_x448_ffdhe2048> | <ch13_gk_x448_ffdhe3072> | <ch13_gk_x448_ffdhe4096> | <ch13_gk_x448_ffdhe6144> | <ch13_gk_x448_ffdhe8192> | <ch13_gk_ffdhe2048_ffdhe3072> | <ch13_gk_ffdhe2048_ffdhe4096> | <ch13_gk_ffdhe2048_ffdhe6144> | <ch13_gk_ffdhe2048_ffdhe8192> | <ch13_gk_ffdhe3072_ffdhe4096> | <ch13_gk_ffdhe3072_ffdhe6144> | <ch13_gk_ffdhe3072_ffdhe8192> | <ch13_gk_ffdhe4096_ffdhe6144> | <ch13_gk_ffdhe4096_ffdhe8192> | <ch13_gk_ffdhe6144_ffdhe8192>) <ch13_exts_b>
<ch13_gk_none> ::= <ch13_exts_a1> <ch_ext_supported_groups> <ch13_exts_a2> <ch_ext_key_share_none>      # an empty key_share asks for a HelloRetryRequest (RFC 9846 4.2.8)
<ch_ext_key_share_none> ::= <et_key_share> <ext_len> <client_shares_none>
<client_shares_none> ::= <vlen16>
<ch13_gk_x25519> ::= <ch13_exts_a1> <ch_ext_sg_x25519> <ch13_exts_a2> <ch_ext_ks_x25519>
<ch_ext_sg_x25519> ::= <et_supported_groups> <ext_len> <named_group_list_x25519>
<named_group_list_x25519> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1}
<ch_ext_ks_x25519> ::= <et_key_share> <ext_len> <client_shares_x25519>
<client_shares_x25519> ::= <vlen16> <ks_x25519>
<ch13_gk_secp256r1> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1> <ch13_exts_a2> <ch_ext_ks_secp256r1>
<ch_ext_sg_secp256r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1>
<named_group_list_secp256r1> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1}
<ch_ext_ks_secp256r1> ::= <et_key_share> <ext_len> <client_shares_secp256r1>
<client_shares_secp256r1> ::= <vlen16> <ks_secp256r1>
<ch13_gk_secp384r1> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1> <ch13_exts_a2> <ch_ext_ks_secp384r1>
<ch_ext_sg_secp384r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1>
<named_group_list_secp384r1> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1}
<ch_ext_ks_secp384r1> ::= <et_key_share> <ext_len> <client_shares_secp384r1>
<client_shares_secp384r1> ::= <vlen16> <ks_secp384r1>
<ch13_gk_secp521r1> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1> <ch13_exts_a2> <ch_ext_ks_secp521r1>
<ch_ext_sg_secp521r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1>
<named_group_list_secp521r1> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1}
<ch_ext_ks_secp521r1> ::= <et_key_share> <ext_len> <client_shares_secp521r1>
<client_shares_secp521r1> ::= <vlen16> <ks_secp521r1>
<ch13_gk_x448> ::= <ch13_exts_a1> <ch_ext_sg_x448> <ch13_exts_a2> <ch_ext_ks_x448>
<ch_ext_sg_x448> ::= <et_supported_groups> <ext_len> <named_group_list_x448>
<named_group_list_x448> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1}
<ch_ext_ks_x448> ::= <et_key_share> <ext_len> <client_shares_x448>
<client_shares_x448> ::= <vlen16> <ks_x448>
<ch13_gk_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_ffdhe2048>
<ch_ext_sg_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe2048>
<named_group_list_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_ffdhe2048>
<client_shares_ffdhe2048> ::= <vlen16> <ks_ffdhe2048>
<ch13_gk_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_ffdhe3072>
<ch_ext_sg_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe3072>
<named_group_list_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_ffdhe3072>
<client_shares_ffdhe3072> ::= <vlen16> <ks_ffdhe3072>
<ch13_gk_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_ffdhe4096>
<ch_ext_sg_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe4096>
<named_group_list_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_ffdhe4096>
<client_shares_ffdhe4096> ::= <vlen16> <ks_ffdhe4096>
<ch13_gk_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_ffdhe6144>
<ch_ext_sg_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe6144>
<named_group_list_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_ffdhe6144>
<client_shares_ffdhe6144> ::= <vlen16> <ks_ffdhe6144>
<ch13_gk_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_ffdhe8192>
<ch_ext_sg_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe8192>
<named_group_list_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_ffdhe8192>
<client_shares_ffdhe8192> ::= <vlen16> <ks_ffdhe8192>
<ch13_gk_x25519_secp256r1> ::= <ch13_exts_a1> <ch_ext_sg_x25519_secp256r1> <ch13_exts_a2> <ch_ext_ks_x25519_secp256r1>
<ch_ext_sg_x25519_secp256r1> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_secp256r1>
<named_group_list_x25519_secp256r1> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1}
<ch_ext_ks_x25519_secp256r1> ::= <et_key_share> <ext_len> <client_shares_x25519_secp256r1>
<client_shares_x25519_secp256r1> ::= <vlen16> <ks_x25519> <ks_secp256r1>
<ch13_gk_x25519_secp384r1> ::= <ch13_exts_a1> <ch_ext_sg_x25519_secp384r1> <ch13_exts_a2> <ch_ext_ks_x25519_secp384r1>
<ch_ext_sg_x25519_secp384r1> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_secp384r1>
<named_group_list_x25519_secp384r1> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1}
<ch_ext_ks_x25519_secp384r1> ::= <et_key_share> <ext_len> <client_shares_x25519_secp384r1>
<client_shares_x25519_secp384r1> ::= <vlen16> <ks_x25519> <ks_secp384r1>
<ch13_gk_x25519_secp521r1> ::= <ch13_exts_a1> <ch_ext_sg_x25519_secp521r1> <ch13_exts_a2> <ch_ext_ks_x25519_secp521r1>
<ch_ext_sg_x25519_secp521r1> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_secp521r1>
<named_group_list_x25519_secp521r1> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1}
<ch_ext_ks_x25519_secp521r1> ::= <et_key_share> <ext_len> <client_shares_x25519_secp521r1>
<client_shares_x25519_secp521r1> ::= <vlen16> <ks_x25519> <ks_secp521r1>
<ch13_gk_x25519_x448> ::= <ch13_exts_a1> <ch_ext_sg_x25519_x448> <ch13_exts_a2> <ch_ext_ks_x25519_x448>
<ch_ext_sg_x25519_x448> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_x448>
<named_group_list_x25519_x448> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_x448> <named_group>{0,1}
<ch_ext_ks_x25519_x448> ::= <et_key_share> <ext_len> <client_shares_x25519_x448>
<client_shares_x25519_x448> ::= <vlen16> <ks_x25519> <ks_x448>
<ch13_gk_x25519_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_x25519_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_x25519_ffdhe2048>
<ch_ext_sg_x25519_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_ffdhe2048>
<named_group_list_x25519_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_x25519_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_x25519_ffdhe2048>
<client_shares_x25519_ffdhe2048> ::= <vlen16> <ks_x25519> <ks_ffdhe2048>
<ch13_gk_x25519_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_x25519_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_x25519_ffdhe3072>
<ch_ext_sg_x25519_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_ffdhe3072>
<named_group_list_x25519_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_x25519_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_x25519_ffdhe3072>
<client_shares_x25519_ffdhe3072> ::= <vlen16> <ks_x25519> <ks_ffdhe3072>
<ch13_gk_x25519_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_x25519_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_x25519_ffdhe4096>
<ch_ext_sg_x25519_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_ffdhe4096>
<named_group_list_x25519_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_x25519_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_x25519_ffdhe4096>
<client_shares_x25519_ffdhe4096> ::= <vlen16> <ks_x25519> <ks_ffdhe4096>
<ch13_gk_x25519_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_x25519_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_x25519_ffdhe6144>
<ch_ext_sg_x25519_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_ffdhe6144>
<named_group_list_x25519_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_x25519_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_x25519_ffdhe6144>
<client_shares_x25519_ffdhe6144> ::= <vlen16> <ks_x25519> <ks_ffdhe6144>
<ch13_gk_x25519_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_x25519_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_x25519_ffdhe8192>
<ch_ext_sg_x25519_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_x25519_ffdhe8192>
<named_group_list_x25519_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_x25519> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_x25519_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_x25519_ffdhe8192>
<client_shares_x25519_ffdhe8192> ::= <vlen16> <ks_x25519> <ks_ffdhe8192>
<ch13_gk_secp256r1_secp384r1> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_secp384r1> <ch13_exts_a2> <ch_ext_ks_secp256r1_secp384r1>
<ch_ext_sg_secp256r1_secp384r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_secp384r1>
<named_group_list_secp256r1_secp384r1> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1}
<ch_ext_ks_secp256r1_secp384r1> ::= <et_key_share> <ext_len> <client_shares_secp256r1_secp384r1>
<client_shares_secp256r1_secp384r1> ::= <vlen16> <ks_secp256r1> <ks_secp384r1>
<ch13_gk_secp256r1_secp521r1> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_secp521r1> <ch13_exts_a2> <ch_ext_ks_secp256r1_secp521r1>
<ch_ext_sg_secp256r1_secp521r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_secp521r1>
<named_group_list_secp256r1_secp521r1> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1}
<ch_ext_ks_secp256r1_secp521r1> ::= <et_key_share> <ext_len> <client_shares_secp256r1_secp521r1>
<client_shares_secp256r1_secp521r1> ::= <vlen16> <ks_secp256r1> <ks_secp521r1>
<ch13_gk_secp256r1_x448> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_x448> <ch13_exts_a2> <ch_ext_ks_secp256r1_x448>
<ch_ext_sg_secp256r1_x448> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_x448>
<named_group_list_secp256r1_x448> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_x448> <named_group>{0,1}
<ch_ext_ks_secp256r1_x448> ::= <et_key_share> <ext_len> <client_shares_secp256r1_x448>
<client_shares_secp256r1_x448> ::= <vlen16> <ks_secp256r1> <ks_x448>
<ch13_gk_secp256r1_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_secp256r1_ffdhe2048>
<ch_ext_sg_secp256r1_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_ffdhe2048>
<named_group_list_secp256r1_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_secp256r1_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_secp256r1_ffdhe2048>
<client_shares_secp256r1_ffdhe2048> ::= <vlen16> <ks_secp256r1> <ks_ffdhe2048>
<ch13_gk_secp256r1_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_secp256r1_ffdhe3072>
<ch_ext_sg_secp256r1_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_ffdhe3072>
<named_group_list_secp256r1_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_secp256r1_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_secp256r1_ffdhe3072>
<client_shares_secp256r1_ffdhe3072> ::= <vlen16> <ks_secp256r1> <ks_ffdhe3072>
<ch13_gk_secp256r1_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_secp256r1_ffdhe4096>
<ch_ext_sg_secp256r1_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_ffdhe4096>
<named_group_list_secp256r1_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_secp256r1_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_secp256r1_ffdhe4096>
<client_shares_secp256r1_ffdhe4096> ::= <vlen16> <ks_secp256r1> <ks_ffdhe4096>
<ch13_gk_secp256r1_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_secp256r1_ffdhe6144>
<ch_ext_sg_secp256r1_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_ffdhe6144>
<named_group_list_secp256r1_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_secp256r1_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_secp256r1_ffdhe6144>
<client_shares_secp256r1_ffdhe6144> ::= <vlen16> <ks_secp256r1> <ks_ffdhe6144>
<ch13_gk_secp256r1_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_secp256r1_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_secp256r1_ffdhe8192>
<ch_ext_sg_secp256r1_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_secp256r1_ffdhe8192>
<named_group_list_secp256r1_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_secp256r1> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_secp256r1_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_secp256r1_ffdhe8192>
<client_shares_secp256r1_ffdhe8192> ::= <vlen16> <ks_secp256r1> <ks_ffdhe8192>
<ch13_gk_secp384r1_secp521r1> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_secp521r1> <ch13_exts_a2> <ch_ext_ks_secp384r1_secp521r1>
<ch_ext_sg_secp384r1_secp521r1> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_secp521r1>
<named_group_list_secp384r1_secp521r1> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1}
<ch_ext_ks_secp384r1_secp521r1> ::= <et_key_share> <ext_len> <client_shares_secp384r1_secp521r1>
<client_shares_secp384r1_secp521r1> ::= <vlen16> <ks_secp384r1> <ks_secp521r1>
<ch13_gk_secp384r1_x448> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_x448> <ch13_exts_a2> <ch_ext_ks_secp384r1_x448>
<ch_ext_sg_secp384r1_x448> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_x448>
<named_group_list_secp384r1_x448> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_x448> <named_group>{0,1}
<ch_ext_ks_secp384r1_x448> ::= <et_key_share> <ext_len> <client_shares_secp384r1_x448>
<client_shares_secp384r1_x448> ::= <vlen16> <ks_secp384r1> <ks_x448>
<ch13_gk_secp384r1_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_secp384r1_ffdhe2048>
<ch_ext_sg_secp384r1_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_ffdhe2048>
<named_group_list_secp384r1_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_secp384r1_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_secp384r1_ffdhe2048>
<client_shares_secp384r1_ffdhe2048> ::= <vlen16> <ks_secp384r1> <ks_ffdhe2048>
<ch13_gk_secp384r1_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_secp384r1_ffdhe3072>
<ch_ext_sg_secp384r1_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_ffdhe3072>
<named_group_list_secp384r1_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_secp384r1_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_secp384r1_ffdhe3072>
<client_shares_secp384r1_ffdhe3072> ::= <vlen16> <ks_secp384r1> <ks_ffdhe3072>
<ch13_gk_secp384r1_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_secp384r1_ffdhe4096>
<ch_ext_sg_secp384r1_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_ffdhe4096>
<named_group_list_secp384r1_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_secp384r1_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_secp384r1_ffdhe4096>
<client_shares_secp384r1_ffdhe4096> ::= <vlen16> <ks_secp384r1> <ks_ffdhe4096>
<ch13_gk_secp384r1_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_secp384r1_ffdhe6144>
<ch_ext_sg_secp384r1_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_ffdhe6144>
<named_group_list_secp384r1_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_secp384r1_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_secp384r1_ffdhe6144>
<client_shares_secp384r1_ffdhe6144> ::= <vlen16> <ks_secp384r1> <ks_ffdhe6144>
<ch13_gk_secp384r1_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_secp384r1_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_secp384r1_ffdhe8192>
<ch_ext_sg_secp384r1_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_secp384r1_ffdhe8192>
<named_group_list_secp384r1_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_secp384r1> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_secp384r1_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_secp384r1_ffdhe8192>
<client_shares_secp384r1_ffdhe8192> ::= <vlen16> <ks_secp384r1> <ks_ffdhe8192>
<ch13_gk_secp521r1_x448> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_x448> <ch13_exts_a2> <ch_ext_ks_secp521r1_x448>
<ch_ext_sg_secp521r1_x448> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_x448>
<named_group_list_secp521r1_x448> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_x448> <named_group>{0,1}
<ch_ext_ks_secp521r1_x448> ::= <et_key_share> <ext_len> <client_shares_secp521r1_x448>
<client_shares_secp521r1_x448> ::= <vlen16> <ks_secp521r1> <ks_x448>
<ch13_gk_secp521r1_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_secp521r1_ffdhe2048>
<ch_ext_sg_secp521r1_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_ffdhe2048>
<named_group_list_secp521r1_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_secp521r1_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_secp521r1_ffdhe2048>
<client_shares_secp521r1_ffdhe2048> ::= <vlen16> <ks_secp521r1> <ks_ffdhe2048>
<ch13_gk_secp521r1_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_secp521r1_ffdhe3072>
<ch_ext_sg_secp521r1_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_ffdhe3072>
<named_group_list_secp521r1_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_secp521r1_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_secp521r1_ffdhe3072>
<client_shares_secp521r1_ffdhe3072> ::= <vlen16> <ks_secp521r1> <ks_ffdhe3072>
<ch13_gk_secp521r1_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_secp521r1_ffdhe4096>
<ch_ext_sg_secp521r1_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_ffdhe4096>
<named_group_list_secp521r1_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_secp521r1_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_secp521r1_ffdhe4096>
<client_shares_secp521r1_ffdhe4096> ::= <vlen16> <ks_secp521r1> <ks_ffdhe4096>
<ch13_gk_secp521r1_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_secp521r1_ffdhe6144>
<ch_ext_sg_secp521r1_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_ffdhe6144>
<named_group_list_secp521r1_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_secp521r1_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_secp521r1_ffdhe6144>
<client_shares_secp521r1_ffdhe6144> ::= <vlen16> <ks_secp521r1> <ks_ffdhe6144>
<ch13_gk_secp521r1_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_secp521r1_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_secp521r1_ffdhe8192>
<ch_ext_sg_secp521r1_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_secp521r1_ffdhe8192>
<named_group_list_secp521r1_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_secp521r1> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_secp521r1_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_secp521r1_ffdhe8192>
<client_shares_secp521r1_ffdhe8192> ::= <vlen16> <ks_secp521r1> <ks_ffdhe8192>
<ch13_gk_x448_ffdhe2048> ::= <ch13_exts_a1> <ch_ext_sg_x448_ffdhe2048> <ch13_exts_a2> <ch_ext_ks_x448_ffdhe2048>
<ch_ext_sg_x448_ffdhe2048> ::= <et_supported_groups> <ext_len> <named_group_list_x448_ffdhe2048>
<named_group_list_x448_ffdhe2048> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1}
<ch_ext_ks_x448_ffdhe2048> ::= <et_key_share> <ext_len> <client_shares_x448_ffdhe2048>
<client_shares_x448_ffdhe2048> ::= <vlen16> <ks_x448> <ks_ffdhe2048>
<ch13_gk_x448_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_x448_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_x448_ffdhe3072>
<ch_ext_sg_x448_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_x448_ffdhe3072>
<named_group_list_x448_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_x448_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_x448_ffdhe3072>
<client_shares_x448_ffdhe3072> ::= <vlen16> <ks_x448> <ks_ffdhe3072>
<ch13_gk_x448_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_x448_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_x448_ffdhe4096>
<ch_ext_sg_x448_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_x448_ffdhe4096>
<named_group_list_x448_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_x448_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_x448_ffdhe4096>
<client_shares_x448_ffdhe4096> ::= <vlen16> <ks_x448> <ks_ffdhe4096>
<ch13_gk_x448_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_x448_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_x448_ffdhe6144>
<ch_ext_sg_x448_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_x448_ffdhe6144>
<named_group_list_x448_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_x448_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_x448_ffdhe6144>
<client_shares_x448_ffdhe6144> ::= <vlen16> <ks_x448> <ks_ffdhe6144>
<ch13_gk_x448_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_x448_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_x448_ffdhe8192>
<ch_ext_sg_x448_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_x448_ffdhe8192>
<named_group_list_x448_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_x448> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_x448_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_x448_ffdhe8192>
<client_shares_x448_ffdhe8192> ::= <vlen16> <ks_x448> <ks_ffdhe8192>
<ch13_gk_ffdhe2048_ffdhe3072> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe2048_ffdhe3072> <ch13_exts_a2> <ch_ext_ks_ffdhe2048_ffdhe3072>
<ch_ext_sg_ffdhe2048_ffdhe3072> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe2048_ffdhe3072>
<named_group_list_ffdhe2048_ffdhe3072> ::= <vlen16> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1}
<ch_ext_ks_ffdhe2048_ffdhe3072> ::= <et_key_share> <ext_len> <client_shares_ffdhe2048_ffdhe3072>
<client_shares_ffdhe2048_ffdhe3072> ::= <vlen16> <ks_ffdhe2048> <ks_ffdhe3072>
<ch13_gk_ffdhe2048_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe2048_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_ffdhe2048_ffdhe4096>
<ch_ext_sg_ffdhe2048_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe2048_ffdhe4096>
<named_group_list_ffdhe2048_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_ffdhe2048_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_ffdhe2048_ffdhe4096>
<client_shares_ffdhe2048_ffdhe4096> ::= <vlen16> <ks_ffdhe2048> <ks_ffdhe4096>
<ch13_gk_ffdhe2048_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe2048_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_ffdhe2048_ffdhe6144>
<ch_ext_sg_ffdhe2048_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe2048_ffdhe6144>
<named_group_list_ffdhe2048_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_ffdhe2048_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_ffdhe2048_ffdhe6144>
<client_shares_ffdhe2048_ffdhe6144> ::= <vlen16> <ks_ffdhe2048> <ks_ffdhe6144>
<ch13_gk_ffdhe2048_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe2048_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_ffdhe2048_ffdhe8192>
<ch_ext_sg_ffdhe2048_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe2048_ffdhe8192>
<named_group_list_ffdhe2048_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_ffdhe2048> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_ffdhe2048_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_ffdhe2048_ffdhe8192>
<client_shares_ffdhe2048_ffdhe8192> ::= <vlen16> <ks_ffdhe2048> <ks_ffdhe8192>
<ch13_gk_ffdhe3072_ffdhe4096> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe3072_ffdhe4096> <ch13_exts_a2> <ch_ext_ks_ffdhe3072_ffdhe4096>
<ch_ext_sg_ffdhe3072_ffdhe4096> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe3072_ffdhe4096>
<named_group_list_ffdhe3072_ffdhe4096> ::= <vlen16> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1}
<ch_ext_ks_ffdhe3072_ffdhe4096> ::= <et_key_share> <ext_len> <client_shares_ffdhe3072_ffdhe4096>
<client_shares_ffdhe3072_ffdhe4096> ::= <vlen16> <ks_ffdhe3072> <ks_ffdhe4096>
<ch13_gk_ffdhe3072_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe3072_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_ffdhe3072_ffdhe6144>
<ch_ext_sg_ffdhe3072_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe3072_ffdhe6144>
<named_group_list_ffdhe3072_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_ffdhe3072_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_ffdhe3072_ffdhe6144>
<client_shares_ffdhe3072_ffdhe6144> ::= <vlen16> <ks_ffdhe3072> <ks_ffdhe6144>
<ch13_gk_ffdhe3072_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe3072_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_ffdhe3072_ffdhe8192>
<ch_ext_sg_ffdhe3072_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe3072_ffdhe8192>
<named_group_list_ffdhe3072_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_ffdhe3072> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_ffdhe3072_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_ffdhe3072_ffdhe8192>
<client_shares_ffdhe3072_ffdhe8192> ::= <vlen16> <ks_ffdhe3072> <ks_ffdhe8192>
<ch13_gk_ffdhe4096_ffdhe6144> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe4096_ffdhe6144> <ch13_exts_a2> <ch_ext_ks_ffdhe4096_ffdhe6144>
<ch_ext_sg_ffdhe4096_ffdhe6144> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe4096_ffdhe6144>
<named_group_list_ffdhe4096_ffdhe6144> ::= <vlen16> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1}
<ch_ext_ks_ffdhe4096_ffdhe6144> ::= <et_key_share> <ext_len> <client_shares_ffdhe4096_ffdhe6144>
<client_shares_ffdhe4096_ffdhe6144> ::= <vlen16> <ks_ffdhe4096> <ks_ffdhe6144>
<ch13_gk_ffdhe4096_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe4096_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_ffdhe4096_ffdhe8192>
<ch_ext_sg_ffdhe4096_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe4096_ffdhe8192>
<named_group_list_ffdhe4096_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_ffdhe4096> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_ffdhe4096_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_ffdhe4096_ffdhe8192>
<client_shares_ffdhe4096_ffdhe8192> ::= <vlen16> <ks_ffdhe4096> <ks_ffdhe8192>
<ch13_gk_ffdhe6144_ffdhe8192> ::= <ch13_exts_a1> <ch_ext_sg_ffdhe6144_ffdhe8192> <ch13_exts_a2> <ch_ext_ks_ffdhe6144_ffdhe8192>
<ch_ext_sg_ffdhe6144_ffdhe8192> ::= <et_supported_groups> <ext_len> <named_group_list_ffdhe6144_ffdhe8192>
<named_group_list_ffdhe6144_ffdhe8192> ::= <vlen16> <named_group>{0,1} <grp_ffdhe6144> <named_group>{0,1} <grp_ffdhe8192> <named_group>{0,1}
<ch_ext_ks_ffdhe6144_ffdhe8192> ::= <et_key_share> <ext_len> <client_shares_ffdhe6144_ffdhe8192>
<client_shares_ffdhe6144_ffdhe8192> ::= <vlen16> <ks_ffdhe6144> <ks_ffdhe8192>
<ch13_exts_a1> ::= <ch_ext_server_name>? <ch_ext_status_request>?
<ch13_exts_a2> ::= <ch_ext_signature_algorithms> <ch_ext_signature_algorithms_cert>? <ch_ext_certificate_authorities>? <ch_ext_alpn>? <ch_ext_extended_master_secret> <ch_ext_supported_versions>
# RFC 9846 4.3.3: signature_algorithms_cert (type 50), the SignatureSchemes the sender accepts in certificate signatures; 4.3.4: certificate_authorities (type 47), a list of DER DistinguishedNames
<ch_ext_signature_algorithms_cert> ::= <et_signature_algorithms_cert> <ext_len> <sig_scheme_list>
<et_signature_algorithms_cert> ::= b'\x00\x32'
<ch_ext_certificate_authorities> ::= <et_certificate_authorities> <ext_len> <ca_names>
<et_certificate_authorities> ::= b'\x00\x2f'
<ca_names> ::= <vlen16> <ca_name>{1,2}
<ca_name> ::= <vlen16> <ca_dn>
<ca_dn> ::= b'\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06tlsgen' | b'\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x0a\x0c\x07Example'
<ch13_exts_b> ::= <ch_ext_psk_key_exchange_modes> <ch_ext_post_handshake_auth>? | <ch_ext_post_handshake_auth> | <ch13_exts_b_psk>
# RFC 9846 4.2.11, 2.2, 2.3 (F18-F20, F37-F39): an offer of resumption: pre_shared_key is the last extension, its identity is one the server never issued (a request that refers to an earlier session),
# one binder per identity; psk_key_exchange_modes (psk_ke / psk_dhe_ke) and optionally early_data go with it. Accepted replies: a full handshake without pre_shared_key, an HRR, an alert (unknown_psk_identity ...)
<ch13_exts_b_psk> ::= <ch_ext_psk_key_exchange_modes> <ch_ext_post_handshake_auth>? <ch_ext_early_data>? <ch_ext_psk_offer>
<ch_ext_psk_offer> ::= <et_pre_shared_key> <ext_len> (<psk_identities_one> <psk_binders_one> | <psk_identities_two> <psk_binders_two>)
<psk_identities_one> ::= <vlen16> <psk_identity_fake>
<psk_identities_two> ::= <vlen16> <psk_identity_fake> <psk_identity_fake>
<psk_binders_one> ::= <vlen16> (b'\x20' <random32> | b'\x30' <random48>)
<psk_binders_two> ::= <vlen16> (b'\x20' <random32> | b'\x30' <random48>) (b'\x20' <random32> | b'\x30' <random48>)
<random48> ::= rb'[\x00-\xff]{48}'      # TODO: a ClientHello without psk_key_exchange_modes (RFC 9846 4.2.9) is not sent (an empty part cannot be set by Fandango)

# Extension type codes (RFC 9846 4.2, IANA registry)
<et_server_name> ::= b'\x00\x00'
<et_max_fragment_length> ::= b'\x00\x01'
<et_status_request> ::= b'\x00\x05'
<et_supported_groups> ::= b'\x00\x0a'
<et_ec_point_formats> ::= b'\x00\x0b'
<et_signature_algorithms> ::= b'\x00\x0d'
<et_alpn> ::= b'\x00\x10'
<et_encrypt_then_mac> ::= b'\x00\x16'
<et_extended_master_secret> ::= b'\x00\x17'
<et_session_ticket> ::= b'\x00\x23'
<et_pre_shared_key> ::= b'\x00\x29'
<et_early_data> ::= b'\x00\x2a'
<et_supported_versions> ::= b'\x00\x2b'
<et_cookie> ::= b'\x00\x2c'
<et_psk_key_exchange_modes> ::= b'\x00\x2d'
<et_post_handshake_auth> ::= b'\x00\x31'
<et_key_share> ::= b'\x00\x33'
<et_renegotiation_info> ::= b'\xff\x01'
<ext_len> ::= <byte>{2}

# server_name (RFC 6066 section 3)
<ch_ext_server_name> ::= <et_server_name> <ext_len> <server_name_list>
<server_name_list> ::= <vlen16> <server_name>      # RFC 6066 3: at most one name of a name_type
<server_name> ::= <name_type_host_name> <hostname_vec>
<name_type_host_name> ::= b'\x00'
<hostname_vec> ::= <vlen16> <host_name>
<host_name> ::= rb'[a-zA-Z0-9.\-]+' := pick_sni()
# status_request (RFC 6066 section 8): OCSP, empty responder list and extensions
# TODO: RFC 6066 8 (F99): only empty responder_id_list and request_extensions are sent. Left out: a non-empty ResponderID list and request_extensions carrying DER OCSP extensions
# (id-pkix-ocsp-nonce etc.): their ASN.1 definitions are in RFC 2560 / RFC 6960, which are not in refs/spec (RFC 6960 is listed over_budget in the manifest) and cannot be obtained. Nearest: <ch_ext_status_request>.
<ch_ext_status_request> ::= <et_status_request> <ext_len> <cert_status_type_ocsp> <responder_id_list> <request_extensions>
<responder_id_list> ::= <vlen16>
<request_extensions> ::= <vlen16>
<cert_status_type_ocsp> ::= b'\x01'
# supported_groups (RFC 8422 5.1.1, RFC 7919 3, RFC 9846 4.2.7)
<ch_ext_supported_groups> ::= <et_supported_groups> <ext_len> <named_group_list>
<named_group_list> ::= <vlen16> <grp_secp256r1> <named_group>{0,3} | <vlen16> <named_group>{1,4}
<named_group> ::= <grp_secp256r1> | <grp_secp384r1> | <grp_secp521r1> | <grp_x25519> | <grp_x448> | <grp_ffdhe2048> | <grp_ffdhe3072> | <grp_ffdhe4096> | <grp_ffdhe6144> | <grp_ffdhe8192>
<grp_secp256r1> ::= b'\x00\x17'
<grp_secp384r1> ::= b'\x00\x18'
<grp_secp521r1> ::= b'\x00\x19'
<grp_x25519> ::= b'\x00\x1d'
<grp_x448> ::= b'\x00\x1e'
<grp_ffdhe2048> ::= b'\x01\x00'
<grp_ffdhe3072> ::= b'\x01\x01'
<grp_ffdhe4096> ::= b'\x01\x02'
<grp_ffdhe6144> ::= b'\x01\x03'
<grp_ffdhe8192> ::= b'\x01\x04'
# ec_point_formats (RFC 8422 5.1.2): uncompressed must be offered
<ch_ext_ec_point_formats> ::= <et_ec_point_formats> <ext_len> <ec_point_format_list>
<ec_point_format_list> ::= <vlen8> <ecpf_uncompressed> <ecpf_other>?
<ecpf_uncompressed> ::= b'\x00'
<ecpf_other> ::= <ecpf_ansix962_compressed_prime> | <ecpf_ansix962_compressed_char2>
<ecpf_ansix962_compressed_prime> ::= b'\x01'
<ecpf_ansix962_compressed_char2> ::= b'\x02'
# signature_algorithms (RFC 5246 7.4.1.4.1, RFC 9846 4.2.3)
<ch_ext_signature_algorithms> ::= <et_signature_algorithms> <ext_len> <sig_scheme_list>
<sig_scheme_list> ::= <vlen16> <sig_ecdsa_secp256r1_sha256> <sig_rsa_pss_rsae_sha256> <sig_rsa_pkcs1_sha256> <sig_scheme>{0,2} | <vlen16> <sig_scheme>{1,5}
<sig_scheme> ::= <sig_rsa_pkcs1_sha256> | <sig_rsa_pkcs1_sha384> | <sig_rsa_pkcs1_sha512> | <sig_ecdsa_secp256r1_sha256> | <sig_ecdsa_secp384r1_sha384> | <sig_ecdsa_secp521r1_sha512> | <sig_rsa_pss_rsae_sha256> | <sig_rsa_pss_rsae_sha384> | <sig_rsa_pss_rsae_sha512> | <sig_ed25519> | <sig_ed448> | <sig_rsa_pss_pss_sha256> | <sig_rsa_pss_pss_sha384> | <sig_rsa_pss_pss_sha512>
<sig_rsa_pkcs1_sha256> ::= b'\x04\x01'
<sig_rsa_pkcs1_sha384> ::= b'\x05\x01'
<sig_rsa_pkcs1_sha512> ::= b'\x06\x01'
<sig_ecdsa_secp256r1_sha256> ::= b'\x04\x03'
<sig_ecdsa_secp384r1_sha384> ::= b'\x05\x03'
<sig_ecdsa_secp521r1_sha512> ::= b'\x06\x03'
<sig_rsa_pss_rsae_sha256> ::= b'\x08\x04'
<sig_rsa_pss_rsae_sha384> ::= b'\x08\x05'
<sig_rsa_pss_rsae_sha512> ::= b'\x08\x06'
<sig_ed25519> ::= b'\x08\x07'
<sig_ed448> ::= b'\x08\x08'
<sig_rsa_pss_pss_sha256> ::= b'\x08\x09'
<sig_rsa_pss_pss_sha384> ::= b'\x08\x0a'
<sig_rsa_pss_pss_sha512> ::= b'\x08\x0b'
<sig_rsa_pkcs1_sha1> ::= b'\x02\x01'
<sig_ecdsa_sha1> ::= b'\x02\x03'
<sig_scheme_any> ::= <byte>{2}
# application_layer_protocol_negotiation (RFC 7301 section 3.1)
<ch_ext_alpn> ::= <et_alpn> <ext_len> <alpn_list>
<alpn_list> ::= <vlen16> <alpn_name>{1,2}
<alpn_name> ::= <vlen8> <alpn_proto>
<alpn_proto> ::= rb'[\x21-\x7e]+' := pick_alpn()
# encrypt_then_mac (RFC 7366 section 2), extended_master_secret (RFC 7627 5.1), empty extension_data
<ch_ext_encrypt_then_mac> ::= <et_encrypt_then_mac> <ext_len>
<ch_ext_extended_master_secret> ::= <et_extended_master_secret> <ext_len>
# SessionTicket (RFC 5077 3.2): empty to request a new ticket
<ch_ext_session_ticket> ::= <et_session_ticket> <ext_len>
# RFC 6066 5 and 6: client_certificate_url (empty) and trusted_ca_keys (an empty trusted_authorities list)
<et_client_certificate_url> ::= b'\x00\x02'
<ch_ext_client_certificate_url> ::= <et_client_certificate_url> <ext_len>
<et_trusted_ca_keys> ::= b'\x00\x03'
<ch_ext_trusted_ca_keys> ::= <et_trusted_ca_keys> <ext_len> (<trusted_authorities_empty> | <trusted_authorities>)
# RFC 6066 6: TrustedAuthority list, one nonterminal per IdentifierType
<trusted_authorities> ::= <vlen16> <trusted_authority>{1,2}
<trusted_authority> ::= <ta_pre_agreed> | <ta_key_sha1_hash> | <ta_x509_name> | <ta_cert_sha1_hash>
<ta_pre_agreed> ::= b'\x00'
<ta_key_sha1_hash> ::= b'\x01' rb'[\x00-\xff]{20}'
<ta_x509_name> ::= b'\x02' <ta_dn>
<ta_dn> ::= <vlen16> <ca_dn>
<ta_cert_sha1_hash> ::= b'\x03' rb'[\x00-\xff]{20}'
<trusted_authorities_empty> ::= <vlen16>
# max_fragment_length (RFC 6066 section 4)
<ch_ext_max_fragment_length> ::= <et_max_fragment_length> <ext_len> <mfl_code>
<mfl_code> ::= <mfl_512> | <mfl_1024> | <mfl_2048> | <mfl_4096>
<mfl_512> ::= b'\x01'
<mfl_1024> ::= b'\x02'
<mfl_2048> ::= b'\x03'
<mfl_4096> ::= b'\x04'
# renegotiation_info (RFC 5746 3.2): empty renegotiated_connection in the initial handshake
<ch_ext_renegotiation_info> ::= <et_renegotiation_info> <ext_len> <renegotiated_connection>
<renegotiated_connection> ::= <vlen8>
# supported_versions in ClientHello (RFC 9846 4.2.1)
<ch_ext_supported_versions> ::= <et_supported_versions> <ext_len> <sv_list>
# RFC 9846 4.2.1: the list may name the versions in any order and may hold unknown values (F29)
<sv_list> ::= <vlen8> <ver_tls13> <ver_tls12>? | <vlen8> <ver_tls12> <ver_tls13> | <vlen8> <ver_tls13> <ver_tls12> <ver_tls11> | <vlen8> <ver_unknown_sv> <ver_tls13>
<ver_unknown_sv> ::= b'\x0a\x0a' | b'\x7f\x1c' | b'\xfa\xfa'
# key_share in ClientHello (RFC 9846 4.2.8): one entry (an empty list requests a HelloRetryRequest)
<ch_ext_key_share> ::= <et_key_share> <ext_len> <client_shares>
<client_shares> ::= <vlen16> <key_share_entry>?
<key_share_entry> ::= <ks_x25519> | <ks_secp256r1> | <ks_secp384r1> | <ks_secp521r1> | <ks_x448> | <ks_ffdhe2048> | <ks_ffdhe3072> | <ks_ffdhe4096> | <ks_ffdhe6144> | <ks_ffdhe8192>
<ks_x25519> ::= <grp_x25519> <kx_vec_x25519>
<kx_vec_x25519> ::= <vlen16> <kx_x25519>
<ks_x448> ::= <grp_x448> <kx_vec_x448>
<kx_vec_x448> ::= <vlen16> <kx_x448>
<ks_secp256r1> ::= <grp_secp256r1> <kx_vec_p256>
<kx_vec_p256> ::= <vlen16> <kx_p256>
<ks_p256_fixed> ::= <grp_secp256r1> <kx_vec_p256_fixed>
<kx_vec_p256_fixed> ::= <vlen16> <kx_p256_fixed>
<ks_secp384r1> ::= <grp_secp384r1> <kx_vec_p384>
<kx_vec_p384> ::= <vlen16> <kx_p384>
<ks_secp521r1> ::= <grp_secp521r1> <kx_vec_p521>
<kx_vec_p521> ::= <vlen16> <kx_p521>
<ks_ffdhe2048> ::= <grp_ffdhe2048> <kx_vec_ffdhe2048>
<kx_vec_ffdhe2048> ::= <vlen16> <kx_ffdhe2048>
<kx_x25519> ::= rb'[\x00-\xff]{32}' := gen_share_x25519()
<kx_x448> ::= rb'[\x00-\xff]{56}' := gen_share_x448()
<kx_p256> ::= rb'[\x00-\xff]{65}' := gen_share_p256()
<kx_p256_fixed> ::= rb'[\x00-\xff]{65}' := gen_share_p256_fixed()
<kx_p384> ::= rb'[\x00-\xff]{97}' := gen_share_p384()
<kx_p521> ::= rb'[\x00-\xff]{133}' := gen_share_p521()
<kx_ffdhe2048> ::= rb'[\x00-\xff]{256}' := gen_share_ffdhe(0x0100)
<ks_ffdhe3072> ::= <grp_ffdhe3072> <kx_vec_ffdhe3072>
<kx_vec_ffdhe3072> ::= <vlen16> <kx_ffdhe3072>
<kx_ffdhe3072> ::= rb'[\x00-\xff]{384}' := gen_share_ffdhe(0x0101)
<ks_ffdhe4096> ::= <grp_ffdhe4096> <kx_vec_ffdhe4096>
<kx_vec_ffdhe4096> ::= <vlen16> <kx_ffdhe4096>
<kx_ffdhe4096> ::= rb'[\x00-\xff]{512}' := gen_share_ffdhe(0x0102)
<ks_ffdhe6144> ::= <grp_ffdhe6144> <kx_vec_ffdhe6144>
<kx_vec_ffdhe6144> ::= <vlen16> <kx_ffdhe6144>
<kx_ffdhe6144> ::= rb'[\x00-\xff]{768}' := gen_share_ffdhe(0x0103)
<ks_ffdhe8192> ::= <grp_ffdhe8192> <kx_vec_ffdhe8192>
<kx_vec_ffdhe8192> ::= <vlen16> <kx_ffdhe8192>
<kx_ffdhe8192> ::= rb'[\x00-\xff]{1024}' := gen_share_ffdhe(0x0104)
# psk_key_exchange_modes (RFC 9846 4.2.9)
<ch_ext_psk_key_exchange_modes> ::= <et_psk_key_exchange_modes> <ext_len> <psk_modes>
<psk_modes> ::= <vlen8> <psk_mode>{1,2}
<psk_mode> ::= <psk_ke> | <psk_dhe_ke>
<psk_ke> ::= b'\x00'
<psk_dhe_ke> ::= b'\x01'
# post_handshake_auth (RFC 9846 4.2.6)
<ch_ext_post_handshake_auth> ::= <et_post_handshake_auth> <ext_len>

# ======================================================================================================================
# SERVER MESSAGES (received) -- RFC 5246 7.4, RFC 9846 4.1-4.4
# ======================================================================================================================
# generic extension (what versions/extensions that manifest.json leaves out add): type, length, opaque data
<ext_generic> ::= <ext_type_any> <ext_len> <ext_data>
<ext_type_any> ::= <byte>{2}

# ServerHello, TLS 1.2 (RFC 5246 7.4.1.3): no supported_versions, key_share or pre_shared_key extension
# the cipher suite decides whether the layer beneath the grammar can derive the keys: AEAD suites of RFC 5288, 5289, 7905
# F62: a ServerHello that is coalesced with the following handshake messages of the flight is the first message of its record, so the record header here is mandatory and its length is any <rec_len>;
# every later message of the flight (<sr_certificate_12>, <sr_server_key_exchange_ecdhe>, <sr_certificate_request_12>, <sr_server_hello_done> ...) has an optional header <rec_hdr_hs>? and follows without one when it is in the same record
<sr_server_hello_12_aead> ::= <rec_hdr_hs> <hs_server_hello_12_aead>
<hs_server_hello_12_aead> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_protected_any> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_other> ::= <rec_hdr_hs> <hs_server_hello_12_other>
<hs_server_hello_12_other> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_other_plain> <comp_method_any> <sh12_extensions>?
<cipher_suite_12_protected_any> ::= b'\xc0\x2b' | b'\xc0\x2c' | b'\xc0\x2f' | b'\xc0\x30' | b'\xcc\xa8' | b'\xcc\xa9' | b'\xc0\x09' | b'\xc0\x0a' | b'\xc0\x13' | b'\xc0\x14' | b'\xc0\x23' | b'\xc0\x24' | b'\xc0\x27' | b'\xc0\x28' | b'\xc0\xac' | b'\xc0\xad' | b'\xc0\xae' | b'\xc0\xaf'
<cipher_suite_12_other_any> ::= b'\x00' rb'[\x07\x0a\x0d\x10\x13\x16\x1c-\x1d\x1f\x21\x23\x25\x2f-\x33\x35-\x39\x3c-\x45\x47-\x61\x66-\x6b\x6e-\x88\x93-\x9a\x9c-\xa5\xac-\xad\xb6-\xb7\xba-\xbe\xc0-\xc4\xc6-\xff]' | b'\x13' rb'[\x00\x06-\xff]' | b'\x56' rb'[\x01-\xff]' | b'\xc0' rb'[\x00\x03-\x05\x08\x0d-\x0f\x12\x1d-\x22\x25-\x26\x29-\x2a\x2d-\x2e\x31-\x32\x34\x3c-\xa3\xb0-\xff]' | b'\xcc' rb'[\x00-\xa7\xaa\xae-\xff]' | b'\xd0' rb'[\x00\x04\x06-\xff]' | rb'[\x01-\x12\x14-\x55\x57-\xbf\xc1-\xcb\xcd-\xcf\xd1-\xff]' <byte>
# the certificate suites other than the static ECDH ones (<sr_server_hello_12_ecdh>)
<cipher_suite_12_other_plain> ::= b'\x00' rb'[\x07\x0a\x0d\x10\x13\x16\x1c-\x1d\x1f\x21\x23\x25\x2f-\x33\x35-\x39\x3c-\x45\x47-\x61\x66-\x6b\x6e-\x88\x93-\x9a\x9c-\xa5\xac-\xad\xb6-\xb7\xba-\xbe\xc0-\xc4\xc6-\xff]' | b'\x13' rb'[\x00\x06-\xff]' | b'\x56' rb'[\x01-\xff]' | b'\xc0' rb'[\x00\x03\x08\x0d\x12\x1d-\x22\x34\x3c-\xa3\xb0-\xff]' | b'\xcc' rb'[\x00-\xa7\xaa\xae-\xff]' | b'\xd0' rb'[\x00\x04\x06-\xff]' | rb'[\x01-\x12\x14-\x55\x57-\xbf\xc1-\xcb\xcd-\xcf\xd1-\xff]' <byte>
# RFC 8422 / RFC 4492 2.1, RFC 5289 (F126): the static ECDH suites, the server's certificate holds the ECDH key (ECDH_ECDSA: signed with ECDSA, ECDH_RSA: signed with RSA); the server sends no ServerKeyExchange
<cipher_suite_12_ecdh_static> ::= b'\xc0\x04' | b'\xc0\x05' | b'\xc0\x0e' | b'\xc0\x0f' | b'\xc0\x25' | b'\xc0\x26' | b'\xc0\x29' | b'\xc0\x2a' | b'\xc0\x2d' | b'\xc0\x2e' | b'\xc0\x31' | b'\xc0\x32'
<sr_server_hello_12_ecdh> ::= <rec_hdr_hs> <hs_server_hello_12_ecdh>
<hs_server_hello_12_ecdh> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_ecdh_static> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_ecdh_ns> ::= <rec_hdr_hs> <hs_server_hello_12_ecdh_ns>
<hs_server_hello_12_ecdh_ns> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_ns> <opaque8> <cipher_suite_12_ecdh_static> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_nocert> ::= <rec_hdr_hs> <hs_server_hello_12_nocert>
<hs_server_hello_12_nocert> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_nocert_any> <comp_method_any> <sh12_extensions>?
<cipher_suite_12_nocert_any> ::= b'\x00\x1b' | b'\x00\x34' | b'\x00\x3a' | b'\x00\x46' | b'\x00\x6c' | b'\x00\x6d' | b'\x00\x89' | b'\x00\x8b' | b'\x00\x8c' | b'\x00\x8d' | b'\x00\x8f' | b'\x00\x90' | b'\x00\x91' | b'\x00\x9b' | b'\x00\xa6' | b'\x00\xa7' | b'\x00\xa8' | b'\x00\xa9' | b'\x00\xaa' | b'\x00\xab' | b'\x00\xae' | b'\x00\xaf' | b'\x00\xb2' | b'\x00\xb3' | b'\x00\xbf' | b'\x00\xc5' | b'\xc0\x17' | b'\xc0\x18' | b'\xc0\x19' | b'\xc0\x1a' | b'\xc0\x1b' | b'\xc0\x1c' | b'\xc0\x35' | b'\xc0\x36' | b'\xc0\x37' | b'\xc0\x38' | b'\xc0\xa4' | b'\xc0\xa5' | b'\xc0\xa6' | b'\xc0\xa7' | b'\xc0\xa8' | b'\xc0\xa9' | b'\xc0\xaa' | b'\xc0\xab' | b'\xcc\xab' | b'\xcc\xac' | b'\xcc\xad' | b'\xd0\x01' | b'\xd0\x02' | b'\xd0\x03' | b'\xd0\x05'
<sr_server_hello_12_aead_ns> ::= <rec_hdr_hs> <hs_server_hello_12_aead_ns>
<hs_server_hello_12_aead_ns> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_ns> <opaque8> <cipher_suite_12_protected_any> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_aead_dg> ::= <rec_hdr_hs> <hs_server_hello_12_aead_dg>
<hs_server_hello_12_aead_dg> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_dg> <opaque8> <cipher_suite_12_protected_any> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_other_ns> ::= <rec_hdr_hs> <hs_server_hello_12_other_ns>
<hs_server_hello_12_other_ns> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_ns> <opaque8> <cipher_suite_12_other_plain> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_other_dg> ::= <rec_hdr_hs> <hs_server_hello_12_other_dg>
<hs_server_hello_12_other_dg> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_dg> <opaque8> <cipher_suite_12_other_any> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_nocert_ns> ::= <rec_hdr_hs> <hs_server_hello_12_nocert_ns>
<hs_server_hello_12_nocert_ns> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_ns> <opaque8> <cipher_suite_12_nocert_any> <comp_method_any> <sh12_extensions>?
<sr_server_hello_12_psk> ::= <rec_hdr_hs> <hs_server_hello_12_psk>
<hs_server_hello_12_psk> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_psk_any> <comp_method_any> <sh12_extensions>?
<cipher_suite_12_psk_any> ::= b'\x00\x8c' | b'\x00\x8d' | b'\x00\xae' | b'\x00\xaf' | b'\x00\xa8' | b'\x00\xa9' | b'\xcc\xab' | b'\xc0\xa4' | b'\xc0\xa5' | b'\xc0\xa8' | b'\xc0\xa9'
<sr_server_hello_12_ecdhe_psk> ::= <rec_hdr_hs> <hs_server_hello_12_ecdhe_psk>
<hs_server_hello_12_ecdhe_psk> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_ecdhe_psk_any> <comp_method_any> <sh12_extensions>?
<cipher_suite_12_ecdhe_psk_any> ::= b'\xc0\x35' | b'\xc0\x36' | b'\xc0\x37' | b'\xc0\x38' | b'\xcc\xac' | b'\xd0\x01' | b'\xd0\x02' | b'\xd0\x03' | b'\xd0\x05'
<sr_server_hello_12_nocert_dg> ::= <rec_hdr_hs> <hs_server_hello_12_nocert_dg>
<hs_server_hello_12_nocert_dg> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random_dg> <opaque8> <cipher_suite_12_nocert_any> <comp_method_any> <sh12_extensions>?
# RFC 9846 4.2.3 (C23, F28): the last 8 octets of the random of a TLS 1.2 ServerHello of a TLS 1.3 server are 44 4F 57 4E 47 52 44 01 (TLS 1.2) or 44 4F 57 4E 47 52 44 00 (TLS 1.1 or below)
<sh12_random_dg> ::= rb'(?!\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c)[\x00-\xff]{24}DOWNGRD[\x00\x01]'
<sh12_random_ns> ::= rb'(?!\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c)(?![\x00-\xff]{24}DOWNGRD[\x00\x01])[\x00-\xff]{32}'
<sh_version_any> ::= <ver_tls12>                              # RFC 5246 E.1: the ClientHello offers at most TLS 1.2, so server_version is 0x0303 (RFC 9846 E.2)
<sh12_extensions> ::= <vlen16_small> <ext_sh12>*
# extension block shorter than 0x1400 bytes: the first length byte is never a record content type (20..23)
<vlen16_small> ::= rb'[\x00-\x13]' <byte>
<ext_sh12> ::= <ext_type_sh12> <ext_len> <ext_data>
# (the high byte is never a record content type 20..23, so the next record header cannot be read as an extension)
# every extension type except pre_shared_key(41), supported_versions(43), key_share(51) (those mark a TLS 1.3 ServerHello)
<ext_type_sh12> ::= rb'[\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea\xfa\xfe\xff]' <byte> | b'\x00' rb'[\x00-\x28\x2a\x2c-\x32\x34-\xff]'

# ServerHello, TLS 1.3 (RFC 9846 4.2.3): legacy_version 0x0303, extensions supported_versions (+key_share/pre_shared_key)
<sr_server_hello_13> ::= <rec_hdr_hs> <hs_server_hello_13>
<hs_server_hello_13> ::= <ht_server_hello> <hs_len> <ver_tls12> <sh13_random> <opaque8> <cipher_suite_13> <comp_null> <sh13_extensions>
# a random other than the fixed one of the HelloRetryRequest: the parser then tells the two messages apart after 32 bytes and needs no
# more data to finish the HelloRetryRequest (Fandango waits 0.15 s while a candidate that is a prefix of the received bytes stays open)
<sh13_random> ::= rb'(?!\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c)[\x00-\xff]{32}'
<sh12_random> ::= rb'(?!\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c)[\x00-\xff]{32}'
# RFC 9846 4.2.3 / 9.2: supported_versions (selected_version 0x0304) is always present; key_share and pre_shared_key at most once, any order
<sh13_extensions> ::= (<vlen16> <ext_sv_selected>
                     | <vlen16> <ext_sv_selected> <ext_ks_selected> | <vlen16> <ext_ks_selected> <ext_sv_selected>)
# RFC 9846 4.2.11, 4.5.1 (C93): a ServerHello that selects a PSK (pre_shared_key) belongs to the flight without Certificate (EncryptedExtensions, Finished); every other ServerHello to the certificate flights
<sr_server_hello_13_psk> ::= <rec_hdr_hs> <hs_server_hello_13_psk>
<hs_server_hello_13_psk> ::= <ht_server_hello> <hs_len> <ver_tls12> <sh13_random> <opaque8> <cipher_suite_13> <comp_null> <sh13_extensions_psk>
<sh13_extensions_psk> ::= (<vlen16> <ext_sv_selected> <ext_psk_selected> | <vlen16> <ext_psk_selected> <ext_sv_selected>
                     | <vlen16> <ext_sv_selected> <ext_ks_selected> <ext_psk_selected> | <vlen16> <ext_sv_selected> <ext_psk_selected> <ext_ks_selected>
                     | <vlen16> <ext_ks_selected> <ext_sv_selected> <ext_psk_selected> | <vlen16> <ext_psk_selected> <ext_sv_selected> <ext_ks_selected>
                     | <vlen16> <ext_ks_selected> <ext_psk_selected> <ext_sv_selected> | <vlen16> <ext_psk_selected> <ext_ks_selected> <ext_sv_selected>)
<ext_sv_selected> ::= <et_supported_versions> <ext_len> <ver_tls13>
<ext_ks_selected> ::= <et_key_share> <ext_len> <named_group_any> <opaque16>
<ext_psk_selected> ::= <et_pre_shared_key> <ext_len> <byte>{2}
<named_group_any> ::= <byte>{2}
# HelloRetryRequest (RFC 9846 4.1.4): a ServerHello with the fixed random SHA-256("HelloRetryRequest")
<sr_hello_retry_request> ::= <rec_hdr_hs> <hs_hello_retry_request>
<hs_hello_retry_request> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_empty> <cipher_suite_13> <comp_null> <hrr_extensions>
<sr_hello_retry_request_sid> ::= <rec_hdr_hs> <hs_hello_retry_request_sid>
<hs_hello_retry_request_sid> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_echo_nz> <cipher_suite_13> <comp_null> <hrr_extensions>
<sid_echo_nz> ::= <sid_short> | <sid_full>      # the echo of a non-empty legacy_session_id (RFC 9846 4.1.3)
<sr_hello_retry_request_cookie> ::= <rec_hdr_hs> <hs_hello_retry_request_cookie>
<hs_hello_retry_request_cookie> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_empty> <cipher_suite_13> <comp_null> <hrr_extensions_cookie>
<sr_hello_retry_request_cookie_sid> ::= <rec_hdr_hs> <hs_hello_retry_request_cookie_sid>
<hs_hello_retry_request_cookie_sid> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_echo_nz> <cipher_suite_13> <comp_null> <hrr_extensions_cookie>
<sr_hello_retry_request_cookie_only> ::= <rec_hdr_hs> <hs_hello_retry_request_cookie_only>
<hs_hello_retry_request_cookie_only> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_empty> <cipher_suite_13> <comp_null> <hrr_extensions_cookie_only>
<sr_hello_retry_request_cookie_only_sid> ::= <rec_hdr_hs> <hs_hello_retry_request_cookie_only_sid>
<hs_hello_retry_request_cookie_only_sid> ::= <ht_server_hello> <hs_len> <ver_tls12> <hrr_random> <sid_echo_nz> <cipher_suite_13> <comp_null> <hrr_extensions_cookie_only>
<hrr_random> ::= b'\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c'
# RFC 9846 4.1.4 / 4.2.4: supported_versions is present; the message asks for a change: a key_share, a cookie, or both (the classes
# differ in what the second ClientHello carries). Each extension type occurs once, in any order.
<hrr_extensions> ::= <vlen16> <ext_sv_selected> <ext_ks_hrr_last> | <vlen16> <ext_ks_hrr> <ext_sv_selected>
# (the extension block of the three-extension variants has more than the 12 bytes of the plain message: the parser tells them apart at once)
<vlen16_hrr3> ::= rb'\x00[\x11-\xff]|[\x01-\xff][\x00-\xff]'
<hrr_extensions_cookie> ::= (<vlen16_hrr3> <ext_sv_selected> <ext_ks_hrr> <ext_cookie_hrr_last> | <vlen16_hrr3> <ext_sv_selected> <ext_cookie_hrr> <ext_ks_hrr_last>
                           | <vlen16_hrr3> <ext_ks_hrr> <ext_sv_selected> <ext_cookie_hrr_last> | <vlen16_hrr3> <ext_ks_hrr> <ext_cookie_hrr> <ext_sv_selected>
                           | <vlen16_hrr3> <ext_cookie_hrr> <ext_sv_selected> <ext_ks_hrr_last> | <vlen16_hrr3> <ext_cookie_hrr> <ext_ks_hrr> <ext_sv_selected>)
<hrr_extensions_cookie_only> ::= <vlen16> <ext_sv_selected> <ext_cookie_hrr_last> | <vlen16> <ext_cookie_hrr> <ext_sv_selected>
<ext_ks_hrr> ::= <et_key_share> <ext_len> <named_group_any>
<ext_ks_hrr_last> ::= <et_key_share> <ext_len> <byte> <lastb>
<ext_cookie_hrr_last> ::= <et_cookie> <ext_len> <cookie_vec_hrr_last>
<cookie_vec_hrr_last> ::= <olen16_nz> <blk64>{(n_(<olen16_nz>) - 1) // 64} <octet>{(n_(<olen16_nz>) - 1) % 64} <lastb>
<ext_cookie_hrr> ::= <et_cookie> <ext_len> <cookie_vec_hrr>
<cookie_vec_hrr> ::= <olen16_nz> <blk64>{(n_(<olen16_nz>)) // 64} <octet>{(n_(<olen16_nz>)) % 64}      # cookie<1..2^16-1>
<olen16_nz> ::= b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>

# Certificate, TLS 1.2 (RFC 5246 7.4.2): ASN.1Cert certificate_list<0..2^24-1>
# RFC 5246 6.2.1: several handshake messages of a flight may share one record. The messages that follow the ServerHello (Certificate, ServerKeyExchange,
# CertificateRequest, ServerHelloDone) therefore carry their record header optionally: after a complete message the next byte is 0x16 (a new record) or the
# handshake type 0x0b..0x0e (the next message in the same record); CertificateStatus (type 22 = 0x16) keeps its mandatory header, so the parse is unique.
# One rule per message, no run of messages is the beginning of another one.
<sr_certificate_12> ::= <rec_hdr_hs>? <hs_certificate_12>
<hs_certificate_12> ::= <ht_certificate> <hs_len> <cert_chain_12>
<cert_chain_12> ::= <vlen24> <opaque24_nz>*
# A Certificate message split over several handshake records (RFC 5246 6.2.1 "Client message boundaries"; the server does so
# when max_fragment_length was negotiated): the first part carries the header, the following parts only data.
<sr_certificate_12_split> ::= <sr_cert_part_first> <sr_hs_part_next>{split_extra_parts(<sr_cert_part_first>)}
<sr_server_key_exchange_split> ::= <sr_ske_part_first> <sr_hs_part_next>{split_extra_parts(<sr_ske_part_first>)}
<sr_ske_part_first> ::= <rec_hdr_hs_full> <ht_server_key_exchange> <hs_len_total> <blk64>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) // 64} <octet>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) % 64}
<sr_cert_part_first> ::= <rec_hdr_hs_full> <ht_certificate> <hs_len_total> <blk64>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) // 64} <octet>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) % 64}
<sr_hs_part_next> ::= <rec_hdr_hs> <rbody_last>
# a stapled OCSP response can be larger than the records of the connection: CertificateStatus split over several records
<sr_certificate_request_12_split> ::= <sr_cr_part_first> <sr_hs_part_next>{split_extra_parts(<sr_cr_part_first>)}
<sr_cr_part_first> ::= <rec_hdr_hs_full> <ht_certificate_request> <hs_len_total> <blk64>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) // 64} <octet>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) % 64}
<certificate_request_12> ::= (<Server:sr_certificate_request_12> | <Server:sr_certificate_request_12_split>)
# ServerHelloDone (4 octets: type and length 0) split over two, three or four handshake records at every composition of the 4 octets (1+3, 2+2, 3+1, 1+1+2, 1+2+1, 2+1+1, 1+1+1+1; RFC 5246 6.2.1: a message may be fragmented across records at any point)
<server_hello_done_12> ::= (<Server:sr_server_hello_done> | <Server:sr_server_hello_done_split>)
<sr_server_hello_done_split> ::= <rec_hdr_hs_n1> <ht_server_hello_done> <rec_hdr_hs_n3> b'\x00\x00\x00' | <rec_hdr_hs_n2> <ht_server_hello_done> b'\x00' <rec_hdr_hs_n2> b'\x00\x00' | <rec_hdr_hs_n3> <ht_server_hello_done> b'\x00\x00' <rec_hdr_hs_n1> b'\x00' | <rec_hdr_hs_n1> <ht_server_hello_done> <rec_hdr_hs_n1> b'\x00' <rec_hdr_hs_n2> b'\x00\x00' | <rec_hdr_hs_n1> <ht_server_hello_done> <rec_hdr_hs_n2> b'\x00\x00' <rec_hdr_hs_n1> b'\x00' | <rec_hdr_hs_n2> <ht_server_hello_done> b'\x00' <rec_hdr_hs_n1> b'\x00' <rec_hdr_hs_n1> b'\x00' | <rec_hdr_hs_n1> <ht_server_hello_done> <rec_hdr_hs_n1> b'\x00' <rec_hdr_hs_n1> b'\x00' <rec_hdr_hs_n1> b'\x00'
<rec_hdr_hs_n1> ::= <ct_handshake> <rec_version_any> b'\x00\x01'
<rec_hdr_hs_n2> ::= <ct_handshake> <rec_version_any> b'\x00\x02'
<rec_hdr_hs_n3> ::= <ct_handshake> <rec_version_any> b'\x00\x03'
<sr_certificate_status_split> ::= <sr_cs_part_first> <sr_hs_part_next>{split_extra_parts(<sr_cs_part_first>)}
<sr_cs_part_first> ::= <rec_hdr_hs_full> <ht_certificate_status> <hs_len_total> <blk64>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) // 64} <octet>{(n_(<rec_hdr_hs_full>.<rec_len_full>) - 4) % 64}
# the first part fills a record of the negotiated size (RFC 6066 4: 2^9, 2^10, 2^11, 2^12; RFC 5246 6.2.1: 2^14)
<hs_len_total> ::= b'\x00' <byte>{2}      # length of the whole message, which is split over several records
<rec_hdr_hs_full> ::= <ct_handshake> <rec_version_any> <rec_len_full>
# TODO: RFC 5246 6.2.1 (F63, F64, F65, F66; nearest nonterminals <sr_cert_part_first>, <sr_ske_part_first>, <sr_cr_part_first>, <sr_cs_part_first>, <sr_hs_part_next>): a handshake message cut at another first-fragment length than
# the five of <rec_len_full>, or into later fragments of unequal length, is not accepted. Reason (todo item 1): the grammar alone decides where a received message ends and a repetition count {expr} can only use values parsed
# earlier (split_extra_parts: the first record fixes the count, later records are taken to have its length). Forms tried in turn 16: (a) (measured in the 600 s dev runs against GnuTLS, wolfSSL and Mbed TLS) <rec_len_full> ::= <byte>{2}:
# every unsplit Certificate / ServerKeyExchange record also parsed as the first part and took the next record as its second part, so the where split_ok failed on conforming flights; (b) extra part counts {1}, {2}, {3} (dropped before a live run):
# an unsplit record followed by the next message would parse as first part + part (the ambiguity check cannot see counts); (c) a generic continuation record: it differs from the first record of the next message only by the running sum of the lengths, which no grammar rule computes.
# The narrowed form keeps the sizes of the negotiated max_fragment_length (2^9..2^12) and 2^14, which is what the servers produce (they never fragment otherwise); <sr_server_hello_done_split> covers every composition of the 4 octets of the ServerHelloDone.
<rec_len_full> ::= b'\x02\x00' | b'\x04\x00' | b'\x08\x00' | b'\x10\x00' | b'\x40\x00'
# ServerKeyExchange (RFC 5246 7.4.3, RFC 8422 5.4): ECDHE (named curve) or DHE parameters + digitally-signed
<sr_server_key_exchange_ecdhe> ::= <rec_hdr_hs>? <hs_ske_ecdhe>
<hs_ske_ecdhe> ::= <ht_server_key_exchange> <hs_len> <ske_ecdhe>
# RFC 4279 2: ServerKeyExchange of the PSK key exchange is the psk_identity_hint<0..2^16-1>; RFC 5489 2: the ECDHE_PSK one adds ECParameters (named_curve) and the ECPoint, without a signature
<sr_server_key_exchange_psk> ::= <rec_hdr_hs>? <hs_ske_psk>
<hs_ske_psk> ::= <ht_server_key_exchange> <hs_len> <opaque16>
<sr_server_key_exchange_ecdhe_psk> ::= <rec_hdr_hs>? <hs_ske_ecdhe_psk>
<hs_ske_ecdhe_psk> ::= <ht_server_key_exchange> <hs_len> <opaque16> b'\x03' <named_group_any> <opaque8>
<sr_server_key_exchange_dhe> ::= <rec_hdr_hs>? <hs_ske_dhe>
<hs_ske_dhe> ::= <ht_server_key_exchange> <hs_len> <ske_dhe>
<ske_ecdhe> ::= b'\x03' <named_group_any> <opaque8> <sig_scheme_any> <opaque16>
<ske_dhe> ::= <ske_dh_p> <opaque16> <opaque16> <sig_scheme_any> <opaque16>
# TODO: ServerKeyExchange of the PSK, DHE_PSK, ECDHE_PSK, DH_anon and ECDH_anon key exchanges (RFC 4279, 5489, 5246 7.4.3, RFC 8422 5.4) is not parsed:
# their framing is a prefix of / not distinguishable from DHE and ECDHE, which makes the grammar wait 0.15 s for more data after every such reply.
<ske_dh_p> ::= <ske_dh_p_len> <blk64>{(n_(<ske_dh_p_len>)) // 64} <octet>{(n_(<ske_dh_p_len>)) % 64}
<ske_dh_p_len> ::= rb'[\x00-\x02\x04-\xff]' <byte>
# CertificateRequest, TLS 1.2 (RFC 5246 7.4.4)
<sr_certificate_request_12> ::= <rec_hdr_hs>? <hs_certificate_request_12>
<hs_certificate_request_12> ::= <ht_certificate_request> <hs_len> <opaque8_nonempty> <cr_sig_algs> <cr_authorities>
<cr_sig_algs> ::= <olen16_sa> <sig_scheme_any>{(n_(<olen16_sa>)) // 2}      # supported_signature_algorithms<2..2^16-2>
<olen16_sa> ::= <byte>{2}
<cr_authorities> ::= <opaque16>                                           # certificate_authorities<0..2^16-1>: DistinguishedNames, passed on
# ServerHelloDone (RFC 5246 7.4.5): empty body
<sr_certificate_status> ::= <rec_hdr_hs> <hs_certificate_status>
<hs_certificate_status> ::= <ht_certificate_status> <hs_len> <cert_status_type_ocsp> <opaque24_nz>       # RFC 6066 8: status_type ocsp, OCSPResponse<1..2^24-1>
<ht_certificate_status> ::= b'\x16'          # RFC 6066 8
<sr_server_hello_done> ::= <rec_hdr_hs>? <hs_server_hello_done>
<hs_server_hello_done> ::= <ht_server_hello_done> b'\x00\x00\x00'      # the body is empty: length 0

# change_cipher_spec (RFC 5246 7.1; RFC 9846 5.1 / D.4 compatibility mode)
<sr_change_cipher_spec> ::= <rec_hdr_ccs> <ccs_value>
<ccs_value> ::= b'\x01'
# Encrypted records (RFC 9846 5.2 TLSCiphertext; RFC 5246 6.2.3): opaque_type 23, opaque fragment

# Alerts (RFC 5246 7.2, RFC 9846 6)
<sr_alert> ::= <rec_hdr_alert> <alert_level_any> <alert_desc_any>
<sr_hello_request> ::= <rec_hdr_hs> <hs_hello_request>
<sr_alert_protocol_version> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_protocol_version>
<sr_alert_illegal_parameter> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_illegal_parameter>
<sr_alert_decode_error_trailing> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_decode_error>
<sr_alert_record_overflow> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_record_overflow>
<sr_alert_illegal_parameter_psk> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_illegal_parameter>
<sr_alert_illegal_parameter_ecpf> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_illegal_parameter>
<sr_alert_missing_extension> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_missing_extension>
<sr_alert_close_notify> ::= <rec_hdr_alert> <alert_level_warning> <alert_desc_close_notify>
<sr_connection_closed> ::= b'[connection closed by server]'
<alert_level_any> ::= <byte>
<alert_desc_any> ::= rb'[\x00-\x14\x16-\x28\x2a-\x3b\x3d-\xff]'     # not decryption_failed_RESERVED, no_certificate_RESERVED, export_restriction_RESERVED (RFC 5246 7.2.2)

# ======================================================================================================================
# ALERTS sent (RFC 5246 7.2, RFC 9846 6)
# ======================================================================================================================
<alert_level_warning> ::= b'\x01'
<alert_level_fatal> ::= b'\x02'
<alert_desc_close_notify> ::= b'\x00'
<alert_desc_unexpected_message> ::= b'\x0a'
<alert_desc_bad_record_mac> ::= b'\x14'
<alert_desc_decryption_failed_RESERVED> ::= b'\x15'
<alert_desc_record_overflow> ::= b'\x16'
<alert_desc_decompression_failure_RESERVED> ::= b'\x1e'
<alert_desc_handshake_failure> ::= b'\x28'
<alert_desc_no_certificate_RESERVED> ::= b'\x29'
<alert_desc_bad_certificate> ::= b'\x2a'
<alert_desc_unsupported_certificate> ::= b'\x2b'
<alert_desc_certificate_revoked> ::= b'\x2c'
<alert_desc_certificate_expired> ::= b'\x2d'
<alert_desc_certificate_unknown> ::= b'\x2e'
<alert_desc_illegal_parameter> ::= b'\x2f'
<alert_desc_unknown_ca> ::= b'\x30'
<alert_desc_access_denied> ::= b'\x31'
<alert_desc_decode_error> ::= b'\x32'
<alert_desc_decrypt_error> ::= b'\x33'
<alert_desc_export_restriction_RESERVED> ::= b'\x3c'
<alert_desc_protocol_version> ::= b'\x46'
<alert_desc_insufficient_security> ::= b'\x47'
<alert_desc_internal_error> ::= b'\x50'
<alert_desc_inappropriate_fallback> ::= b'\x56'
<alert_desc_user_canceled> ::= b'\x5a'
<alert_desc_no_renegotiation> ::= b'\x64'
<alert_desc_missing_extension> ::= b'\x6d'
<alert_desc_unsupported_extension> ::= b'\x6e'
<alert_desc_certificate_unobtainable> ::= b'\x6f'
<alert_desc_unrecognized_name> ::= b'\x70'
<alert_desc_bad_certificate_status_response> ::= b'\x71'
<alert_desc_bad_certificate_hash_value> ::= b'\x72'
<alert_desc_unknown_psk_identity> ::= b'\x73'
<alert_desc_certificate_required> ::= b'\x74'
<alert_desc_general_error> ::= b'\x75'
<alert_desc_no_application_protocol> ::= b'\x78'
<alert_close_notify> ::= <sent_rec_hdr_alert> <alert_level_warning> <alert_desc_close_notify>
<alert_fatal> ::= <sent_rec_hdr_alert> <alert_level_fatal> <alert_desc_fatal>
# RFC 6066 9 / C265: alert 112 (unrecognized_name) and 111/113/114 are only sent to a peer that sent an extended hello: not sent in TLS 1.2 (the ServerHello may carry no extensions)
<alert_desc_fatal> ::= <alert_desc_unexpected_message> | <alert_desc_handshake_failure> | <alert_desc_illegal_parameter> | <alert_desc_decode_error> | <alert_desc_internal_error> | <alert_desc_protocol_version> | <alert_desc_bad_certificate> | <alert_desc_unknown_ca> | <alert_desc_access_denied> | <alert_desc_decrypt_error> | <alert_desc_insufficient_security> | <alert_desc_unsupported_extension> | <alert_desc_missing_extension> | <alert_desc_general_error> | <alert_desc_bad_record_mac> | <alert_desc_record_overflow> | <alert_desc_decompression_failure_RESERVED> | <alert_desc_unsupported_certificate> | <alert_desc_certificate_revoked> | <alert_desc_certificate_expired> | <alert_desc_certificate_unknown> | <alert_desc_inappropriate_fallback> | <alert_desc_no_application_protocol>

# ---- Messages that break a mandatory requirement (each with its own nonterminal)
# Finished sent in the clear before ClientKeyExchange (RFC 5246 7.4.9)
<plain_finished_record> ::= <sent_rec_hdr_hs12> <hs_plain_finished>
<hs_plain_finished> ::= <ht_finished> <hs_len> <byte>{12}
# a record that cannot be decrypted (RFC 9846 5.2)
<garbage_encrypted_record> ::= <ct_application_data> <ver_tls12> <garbage_len> <byte>{n_(<garbage_len>)}
<garbage_len> ::= b'\x00' rb'[\x11-\xff]'
<unknown_type_record> ::= <ct_unknown> <ver_tls12> <unknown_len> <byte>{n_(<unknown_len>)}
<ct_unknown> ::= rb'[\x1a-\x7f]'        # a content type that is not 20, 21, 22, 23 (nor 24 heartbeat, nor 25)
<unknown_len> ::= b'\x00' rb'[\x01-\x10]'
<close_notify_fatal_record_13> ::= <sent_rec_hdr_enc> <enc_ccnf>
<enc_ccnf> ::= rb'[\x00-\xff]+' := protect(<inner_ccnf>)
<inner_ccnf> ::= <alert_level_fatal> <alert_desc_close_notify> <inner_type_alert> <inner_pad_sent>
<client_zero_plaintext_record_13> ::= <sent_rec_hdr_enc> <enc_czero>
<enc_czero> ::= rb'[\x00-\xff]+' := protect(<inner_czero>)
<inner_czero> ::= b'\x00'{1,16}
<oversize_protected_record> ::= <ct_application_data> <ver_tls12> b'\x41\x01' rb'[\x00-\xff]{16641}'      # 2^14 + 257 bytes
<warning_error_alert_record_13> ::= <sent_rec_hdr_enc> <enc_cwarn>
<enc_cwarn> ::= rb'[\x00-\xff]+' := protect(<inner_cwarn>)
<inner_cwarn> ::= <alert_level_warning> <alert_desc_fatal13> <inner_type_alert> <inner_pad_sent>
# RFC 9846 6.2: a protected fatal alert of every description of the registry (TLS 1.3: the extended hello of the server is always there, so 112 and 113 may be sent)
<fatal_alert_record_13> ::= <sent_rec_hdr_enc> <enc_cfatal>
<enc_cfatal> ::= rb'[\x00-\xff]+' := protect(<inner_cfatal>)
<inner_cfatal> ::= <alert_level_fatal> <alert_desc_fatal13> <inner_type_alert> <inner_pad_sent>
<alert_desc_fatal13> ::= <alert_desc_unexpected_message> | <alert_desc_bad_record_mac> | <alert_desc_record_overflow> | <alert_desc_handshake_failure> | <alert_desc_bad_certificate> | <alert_desc_unsupported_certificate> | <alert_desc_certificate_revoked> | <alert_desc_certificate_expired> | <alert_desc_certificate_unknown> | <alert_desc_illegal_parameter> | <alert_desc_unknown_ca> | <alert_desc_access_denied> | <alert_desc_decode_error> | <alert_desc_decrypt_error> | <alert_desc_protocol_version> | <alert_desc_insufficient_security> | <alert_desc_internal_error> | <alert_desc_inappropriate_fallback> | <alert_desc_missing_extension> | <alert_desc_unsupported_extension> | <alert_desc_unrecognized_name> | <alert_desc_bad_certificate_status_response> | <alert_desc_unknown_psk_identity> | <alert_desc_certificate_required> | <alert_desc_no_application_protocol>
# RFC 9846 5.1 "An Alert record contains exactly one Alert message" (C142): two alerts in one record
<two_alerts_record_13> ::= <sent_rec_hdr_enc> <enc_c2alerts>
<enc_c2alerts> ::= rb'[\x00-\xff]+' := protect(<inner_c2alerts>)
<inner_c2alerts> ::= <alert_level_warning> (<alert_desc_user_canceled> | <alert_desc_close_notify>) <alert_level_warning> <alert_desc_user_canceled> <inner_type_alert> <inner_pad_sent>
# RFC 9846 5.4 "The padding ... TLSInnerPlaintext.length MUST NOT exceed 2^14 + 1" (C155): an inner plaintext of 2^14 + 1 + 16 bytes inside a TLSCiphertext of at most 2^14 + 256
<big_inner_record_13> ::= <sent_rec_hdr_enc> <enc_cbig>
<enc_cbig> ::= rb'[\x00-\xff]+' := protect(<inner_cbig>)
<inner_cbig> ::= <app_payload> <inner_type_application_data> <inner_pad_big>
<inner_pad_big> ::= rb'\x00{16400}'
# RFC 9846 5.1, 5.4 (F17): application_data records with zero-length content are allowed (padding only); Alert records with zero-length content MUST NOT be sent (C154): the receiver terminates with unexpected_message
<ex_app_data_empty_13> ::= <req_app_data_empty_13> <rep_app_data_13>
<req_app_data_empty_13> ::= <TimerControl:app_timer_start> <Client:app_data_empty_record_13>
<app_data_empty_record_13> ::= <sent_rec_hdr_enc> <enc_cappe>
<enc_cappe> ::= rb'[\x00-\xff]+' := protect(<inner_cappe>)
<inner_cappe> ::= <inner_type_application_data> <inner_pad_sent>
<ex_empty_alert_13> ::= <req_empty_alert_13> <rep_unexpected_message_13>
<req_empty_alert_13> ::= <Client:client_empty_alert_record_13>
<client_empty_alert_record_13> ::= <sent_rec_hdr_enc> <enc_cemptyal>
<enc_cemptyal> ::= rb'[\x00-\xff]+' := protect(<inner_cemptyal>)
<inner_cemptyal> ::= <inner_type_alert> <inner_pad_sent>
<client_empty_handshake_record_13> ::= <sent_rec_hdr_enc> <enc_cemptyhs>
<enc_cemptyhs> ::= rb'[\x00-\xff]+' := protect(<inner_cemptyhs>)
<inner_cemptyhs> ::= <inner_type_handshake> <inner_pad_sent>

# ======================================================================================================================
# TLS 1.3 PROTECTED RECORDS (RFC 9846 5.2): TLSCiphertext carries a TLSInnerPlaintext = content || content_type || zeros.
# <enc_x> (the ciphertext) and <inner_x> (the TLSInnerPlaintext) are two representations of the same data, translated by a
# converter in each direction (protect / unprotect, using the keys of the layer beneath the grammar).
# ======================================================================================================================
<octet> ::= rb'[\x00-\xff]'
<blk64> ::= rb'[\x00-\xff]{64}'
# The body of a record: as many bytes as the length field of the record header says (the nearest <rec_len> before it). One shared
# nonterminal for all records: every computed repetition of the grammar is a constraint Fandango evaluates over the whole tree.
<ext_data> ::= <blk64>{(n_(<ext_len>)) // 64} <octet>{(n_(<ext_len>)) % 64}
<rbody_last> ::= <blk64>{(n_(<rec_len>) - 1) // 64} <octet>{(n_(<rec_len>) - 1) % 64} <lastb>
# The last byte of a message that ends a server flight is a choice of literals: the parser (Fandango's IterativeParser.can_continue)
# takes a regex terminal that matched up to the end of the input for one that may grow, and waits 0.15 s for more data.
<lastb> ::= b'\x00' | b'\x01' | b'\x02' | b'\x03' | b'\x04' | b'\x05' | b'\x06' | b'\x07' | b'\x08' | b'\x09' | b'\x0a' | b'\x0b' | b'\x0c' | b'\x0d' | b'\x0e' | b'\x0f' | b'\x10' | b'\x11' | b'\x12' | b'\x13' | b'\x14' | b'\x15' | b'\x16' | b'\x17' | b'\x18' | b'\x19' | b'\x1a' | b'\x1b' | b'\x1c' | b'\x1d' | b'\x1e' | b'\x1f' | b'\x20' | b'\x21' | b'\x22' | b'\x23' | b'\x24' | b'\x25' | b'\x26' | b'\x27' | b'\x28' | b'\x29' | b'\x2a' | b'\x2b' | b'\x2c' | b'\x2d' | b'\x2e' | b'\x2f' | b'\x30' | b'\x31' | b'\x32' | b'\x33' | b'\x34' | b'\x35' | b'\x36' | b'\x37' | b'\x38' | b'\x39' | b'\x3a' | b'\x3b' | b'\x3c' | b'\x3d' | b'\x3e' | b'\x3f' | b'\x40' | b'\x41' | b'\x42' | b'\x43' | b'\x44' | b'\x45' | b'\x46' | b'\x47' | b'\x48' | b'\x49' | b'\x4a' | b'\x4b' | b'\x4c' | b'\x4d' | b'\x4e' | b'\x4f' | b'\x50' | b'\x51' | b'\x52' | b'\x53' | b'\x54' | b'\x55' | b'\x56' | b'\x57' | b'\x58' | b'\x59' | b'\x5a' | b'\x5b' | b'\x5c' | b'\x5d' | b'\x5e' | b'\x5f' | b'\x60' | b'\x61' | b'\x62' | b'\x63' | b'\x64' | b'\x65' | b'\x66' | b'\x67' | b'\x68' | b'\x69' | b'\x6a' | b'\x6b' | b'\x6c' | b'\x6d' | b'\x6e' | b'\x6f' | b'\x70' | b'\x71' | b'\x72' | b'\x73' | b'\x74' | b'\x75' | b'\x76' | b'\x77' | b'\x78' | b'\x79' | b'\x7a' | b'\x7b' | b'\x7c' | b'\x7d' | b'\x7e' | b'\x7f' | b'\x80' | b'\x81' | b'\x82' | b'\x83' | b'\x84' | b'\x85' | b'\x86' | b'\x87' | b'\x88' | b'\x89' | b'\x8a' | b'\x8b' | b'\x8c' | b'\x8d' | b'\x8e' | b'\x8f' | b'\x90' | b'\x91' | b'\x92' | b'\x93' | b'\x94' | b'\x95' | b'\x96' | b'\x97' | b'\x98' | b'\x99' | b'\x9a' | b'\x9b' | b'\x9c' | b'\x9d' | b'\x9e' | b'\x9f' | b'\xa0' | b'\xa1' | b'\xa2' | b'\xa3' | b'\xa4' | b'\xa5' | b'\xa6' | b'\xa7' | b'\xa8' | b'\xa9' | b'\xaa' | b'\xab' | b'\xac' | b'\xad' | b'\xae' | b'\xaf' | b'\xb0' | b'\xb1' | b'\xb2' | b'\xb3' | b'\xb4' | b'\xb5' | b'\xb6' | b'\xb7' | b'\xb8' | b'\xb9' | b'\xba' | b'\xbb' | b'\xbc' | b'\xbd' | b'\xbe' | b'\xbf' | b'\xc0' | b'\xc1' | b'\xc2' | b'\xc3' | b'\xc4' | b'\xc5' | b'\xc6' | b'\xc7' | b'\xc8' | b'\xc9' | b'\xca' | b'\xcb' | b'\xcc' | b'\xcd' | b'\xce' | b'\xcf' | b'\xd0' | b'\xd1' | b'\xd2' | b'\xd3' | b'\xd4' | b'\xd5' | b'\xd6' | b'\xd7' | b'\xd8' | b'\xd9' | b'\xda' | b'\xdb' | b'\xdc' | b'\xdd' | b'\xde' | b'\xdf' | b'\xe0' | b'\xe1' | b'\xe2' | b'\xe3' | b'\xe4' | b'\xe5' | b'\xe6' | b'\xe7' | b'\xe8' | b'\xe9' | b'\xea' | b'\xeb' | b'\xec' | b'\xed' | b'\xee' | b'\xef' | b'\xf0' | b'\xf1' | b'\xf2' | b'\xf3' | b'\xf4' | b'\xf5' | b'\xf6' | b'\xf7' | b'\xf8' | b'\xf9' | b'\xfa' | b'\xfb' | b'\xfc' | b'\xfd' | b'\xfe' | b'\xff'
<rec_hdr_enc> ::= <ct_application_data> <rec_version_any> <rec_len>              # received: opaque_type 23, ignored version
<sent_rec_hdr_enc> ::= <ct_application_data> <ver_tls12> <rec_len>              # sent: opaque_type 23, legacy_record_version 0x0303
<inner_type_change_cipher_spec> ::= b'\x14'
<inner_type_alert> ::= b'\x15'
<inner_type_handshake> ::= b'\x16'
<inner_type_application_data> ::= b'\x17'
<inner_pad> ::= b'\x00'*                                                           # received: any zero padding (RFC 9846 5.4)
<inner_pad_sent> ::= b'\x00'{0,3} | b'\x00'{4,16}                                  # sent: no, short or longer padding (RFC 9846 5.4)

# Extension blocks of TLS 1.3 messages (RFC 9846 4.2): extensions are generic here; the high byte of a type is never a
# record content type, so the content type that follows an extension block cannot be read as the start of an extension.
<ext_type_safe> ::= rb'[\x00\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea\xfa\xfe\xff]' <byte>
<ext_generic_13> ::= <ext_type_safe> <ext_len_r> <blk64>{(n_(<ext_len_r>)) // 64} <octet>{(n_(<ext_len_r>)) % 64}
<ext_len_r> ::= <byte>{2}
<ext_block_13> ::= <ext_block_empty_13> | <ext_block_full_13>
<ext_block_empty_13> ::= b'\x00\x00'
<ext_block_full_13> ::= <vlen16_nz> <ext_generic_13>+
<vlen16_nz> ::= b'\x00' rb'[\x01-\xff]' | rb'[\x01-\x13]' <byte>

# ---- received: EncryptedExtensions (RFC 9846 4.3.1)
<sr_enc_encrypted_extensions> ::= <rec_hdr_enc> <enc_ee>
<enc_ee> ::= <rbody_last> := protect(<inner_ee>)
# TODO: RFC 9846 5.1 (F4, F5, F10, F16; nearest nonterminals <inner_ee>, <inner_cr>, <inner_nst>, <rep_13_server_flight>, <unsolicited_13>): a protected handshake message cut over several consecutive records is not accepted, and post-handshake
# messages are coalesced as <sr_enc_new_session_tickets>, <sr_enc_post_run_k>, <sr_enc_post_run_kreq>, <sr_enc_post_run_c> and <sr_enc_post_run_c_kreq> (whole messages, KeyUpdate last). Reason (todo item 1): the converter pair <enc_x> := protect(<inner_x>) turns one record into one plaintext, the grammar alone decides where a received message ends, and
# neither the number of records nor the cut points of a cut message is a value parsed earlier, so no repetition count {expr} states them; a rule for generic fragment records cannot tell a continuation record from the first record of the next
# message (both are an arbitrary plaintext behind the same record header), so one parse per message, a state after the flight that depends on the Finished having arrived, and a flight that ends where the client sends cannot hold together; a where
# that decided the end is not allowed. The servers under test never fragment, so the form could not be tested live either.
<inner_ee> ::= <hs_encrypted_extensions> <inner_type_handshake> <inner_pad> := unprotect(<enc_ee>)
<hs_encrypted_extensions> ::= <ht_encrypted_extensions> <hs_len> <ext_block_13>
# ---- received: CertificateRequest (RFC 9846 4.3.2)
<sr_enc_certificate_request> ::= <rec_hdr_enc> <enc_cr>
<enc_cr> ::= <rbody_last> := protect(<inner_cr>)
<inner_cr> ::= <hs_certificate_request_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_cr>)
<hs_certificate_request_13> ::= <ht_certificate_request> <hs_len> <cr_context_13> <ext_block_cr_13>
# RFC 9846 4.2.4 (F32) and 4.2.5 (F33): the CertificateRequest's certificate_authorities (type 47) and oid_filters (type 48) extensions have a rule of their own, the generic rule excludes both types.
# certificate_authorities: DistinguishedName authorities<3..2^16-1>, opaque DistinguishedName<1..2^16-1> (a DER X.501 Name, which always starts with the SEQUENCE tag 0x30: every valid name is derived,
# the tag keeps the name list from running into the next extension). oid_filters: OIDFilter filters<0..2^16-1>, OIDFilter {opaque certificate_extension_oid<1..2^8-1>; opaque certificate_extension_values<0..2^16-1>}
# (the first octet of an OIDFilter is a non-zero length, the first octet of every extension type in a CertificateRequest is 0x00, so the lists do not run into the next extension either)
<ext_block_cr_13> ::= <ext_block_empty_13> | <vlen16_nz> <ext_cr_13>+
<ext_cr_13> ::= <ext_ca_13> | <ext_oidf_13> | <ext_generic_cr_13>
<ext_ca_13> ::= <et_certificate_authorities> <ext_len> <ca_list_13>
<ca_list_13> ::= <vlen16_nz> <ca_name_13>+
<ca_name_13> ::= <olen16_ca> b'\x30' <blk64>{(n_(<olen16_ca>) - 1) // 64} <octet>{(n_(<olen16_ca>) - 1) % 64}
<olen16_ca> ::= (b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>)
<ext_oidf_13> ::= <et_oid_filters> <ext_len> <oidf_list_13>
<oidf_list_13> ::= <vlen16> <oidf_13>*
<oidf_13> ::= <olen8_oid> <blk64>{(n_(<olen8_oid>)) // 64} <octet>{(n_(<olen8_oid>)) % 64} <olen16_oidv> <blk64>{(n_(<olen16_oidv>)) // 64} <octet>{(n_(<olen16_oidv>)) % 64}
<olen8_oid> ::= rb'[\x01-\xff]'
<olen16_oidv> ::= <byte>{2}
<ext_type_cr> ::= rb'[\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea\xfa\xfe\xff]' <byte> | b'\x00' rb'[\x00-\x2e\x31-\xff]'
<ext_generic_cr_13> ::= <ext_type_cr> <ext_len_cr> <blk64>{(n_(<ext_len_cr>)) // 64} <octet>{(n_(<ext_len_cr>)) % 64}
<ext_len_cr> ::= <byte>{2}
<cr_context_13> ::= <opaque8_in>
# ---- received: Certificate (RFC 9846 4.4.2)
<sr_enc_certificate> ::= <rec_hdr_enc> <enc_cert>
<enc_cert> ::= <rbody_last> := protect(<inner_cert>)
<inner_cert> ::= <hs_certificate_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_cert>)
<hs_certificate_13> ::= <ht_certificate> <hs_len> <cert_context_13> <cert_list_13>
<cert_context_13> ::= b'\x00'                                   # RFC 9846 4.5.1: zero length for server authentication
<cert_list_13> ::= <vlen24> <cert_entry_13>+                      # RFC 9846 4.5.1: the server's list is not empty
<cert_entry_13> ::= <opaque24_nz> <ext_block_cert_13>
# RFC 9846 4.4.2.1 (F40): the status_request extension of a CertificateEntry carries a CertificateStatus (RFC 6066 8: status_type ocsp(1), OCSPResponse<1..2^24-1>): its own rule, excluded from the generic one
<ext_block_cert_13> ::= <ext_block_empty_13> | <vlen16_nz> <ext_cert_13>+
<ext_cert_13> ::= <ext_status_cert_13> | <ext_generic_nostatus_13>
<ext_status_cert_13> ::= <et_status_request> <ext_len> <cert_status_type_ocsp> <opaque24_ocsp>
<opaque24_ocsp> ::= <olen24_ocsp> <blk64>{(n_(<olen24_ocsp>)) // 64} <octet>{(n_(<olen24_ocsp>)) % 64}
<olen24_ocsp> ::= b'\x00' (b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>)
<ext_type_nostatus> ::= rb'[\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea\xfa\xfe\xff]' <byte> | b'\x00' rb'[\x00-\x04\x06-\xff]'
<ext_generic_nostatus_13> ::= <ext_type_nostatus> <ext_len_ns> <blk64>{(n_(<ext_len_ns>)) // 64} <octet>{(n_(<ext_len_ns>)) % 64}
<ext_len_ns> ::= <byte>{2}
# ---- received: CertificateVerify (RFC 9846 4.4.3)
<sr_enc_certificate_verify> ::= <rec_hdr_enc> <enc_cv>
<enc_cv> ::= <rbody_last> := protect(<inner_cv>)
<inner_cv> ::= <hs_certificate_verify_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_cv>)
<hs_certificate_verify_13> ::= <ht_certificate_verify> <hs_len> <sig_scheme_any> <opaque16_in>
# ---- received: Finished (RFC 9846 4.4.4)
<sr_enc_finished> ::= <rec_hdr_enc> <enc_fin>
<enc_fin> ::= <rbody_last> := protect(<inner_fin>)
<inner_fin> ::= <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_fin>)
<hs_finished_13> ::= <ht_finished> <hs_len> <verify_data_any>
<verify_data_any> ::= rb'[\x00-\xff]{32}' | rb'[\x00-\xff]{48}'          # Hash.length of the cipher suite's hash (RFC 9846 4.4.4)
# ---- received: the flight coalesced into one record (RFC 9846 5.1: handshake messages may be coalesced into a single TLSPlaintext/TLSCiphertext)
<sr_enc_flight_whole> ::= <rec_hdr_enc> <enc_flight_whole>
<enc_flight_whole> ::= <rbody_last> := protect(<inner_flight_whole>)
<inner_flight_whole> ::= <hs_encrypted_extensions> <hs_certificate_13> <hs_certificate_verify_13> <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_flight_whole>)
<sr_enc_flight_part> ::= <rec_hdr_enc> <enc_flight_part>
<enc_flight_part> ::= <rbody_last> := protect(<inner_flight_part>)
<inner_flight_part> ::= <hs_encrypted_extensions> <hs_certificate_13> <hs_certificate_verify_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_flight_part>)
# RFC 9846 5.1: handshake messages may be coalesced into one protected record: the server's flight in any grouping of consecutive messages (a run of two or more messages has a record rule of its own; ECV and ECVF are <sr_enc_flight_part> and <sr_enc_flight_whole>)
<sr_enc_run_EC> ::= <rec_hdr_enc> <enc_run_EC>
<enc_run_EC> ::= <rbody_last> := protect(<inner_run_EC>)
<inner_run_EC> ::= <hs_encrypted_extensions> <hs_certificate_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_EC>)
<sr_enc_run_CV> ::= <rec_hdr_enc> <enc_run_CV>
<enc_run_CV> ::= <rbody_last> := protect(<inner_run_CV>)
<inner_run_CV> ::= <hs_certificate_13> <hs_certificate_verify_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_CV>)
<sr_enc_run_CVF> ::= <rec_hdr_enc> <enc_run_CVF>
<enc_run_CVF> ::= <rbody_last> := protect(<inner_run_CVF>)
<inner_run_CVF> ::= <hs_certificate_13> <hs_certificate_verify_13> <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_CVF>)
<sr_enc_run_VF> ::= <rec_hdr_enc> <enc_run_VF>
<enc_run_VF> ::= <rbody_last> := protect(<inner_run_VF>)
<inner_run_VF> ::= <hs_certificate_verify_13> <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_VF>)
<sr_enc_run_ER> ::= <rec_hdr_enc> <enc_run_ER>
<enc_run_ER> ::= <rbody_last> := protect(<inner_run_ER>)
<inner_run_ER> ::= <hs_encrypted_extensions> <hs_certificate_request_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_ER>)
<sr_enc_run_ERC> ::= <rec_hdr_enc> <enc_run_ERC>
<enc_run_ERC> ::= <rbody_last> := protect(<inner_run_ERC>)
<inner_run_ERC> ::= <hs_encrypted_extensions> <hs_certificate_request_13> <hs_certificate_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_ERC>)
<sr_enc_run_ERCV> ::= <rec_hdr_enc> <enc_run_ERCV>
<enc_run_ERCV> ::= <rbody_last> := protect(<inner_run_ERCV>)
<inner_run_ERCV> ::= <hs_encrypted_extensions> <hs_certificate_request_13> <hs_certificate_13> <hs_certificate_verify_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_ERCV>)
<sr_enc_run_ERCVF> ::= <rec_hdr_enc> <enc_run_ERCVF>
<enc_run_ERCVF> ::= <rbody_last> := protect(<inner_run_ERCVF>)
<inner_run_ERCVF> ::= <hs_encrypted_extensions> <hs_certificate_request_13> <hs_certificate_13> <hs_certificate_verify_13> <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_ERCVF>)
<sr_enc_run_RC> ::= <rec_hdr_enc> <enc_run_RC>
<enc_run_RC> ::= <rbody_last> := protect(<inner_run_RC>)
<inner_run_RC> ::= <hs_certificate_request_13> <hs_certificate_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_RC>)
<sr_enc_run_RCV> ::= <rec_hdr_enc> <enc_run_RCV>
<enc_run_RCV> ::= <rbody_last> := protect(<inner_run_RCV>)
<inner_run_RCV> ::= <hs_certificate_request_13> <hs_certificate_13> <hs_certificate_verify_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_RCV>)
<sr_enc_run_RCVF> ::= <rec_hdr_enc> <enc_run_RCVF>
<enc_run_RCVF> ::= <rbody_last> := protect(<inner_run_RCVF>)
<inner_run_RCVF> ::= <hs_certificate_request_13> <hs_certificate_13> <hs_certificate_verify_13> <hs_finished_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_run_RCVF>)
# two or more NewSessionTicket messages in one record (RFC 9846 4.6.1, 5.1)
<sr_enc_new_session_tickets> ::= <rec_hdr_enc> <enc_nsts>
<enc_nsts> ::= <rbody_last> := protect(<inner_nsts>)
<inner_nsts> ::= <hs_new_session_ticket_13> <hs_new_session_ticket_13>+ <inner_type_handshake> <inner_pad> := unprotect(<enc_nsts>)
# post-handshake handshake messages (NewSessionTicket, CertificateRequest, KeyUpdate) in any coalescing in one protected record (RFC 9846 5.1; F5, F10, F16): the record is parsed from the unprotected plaintext,
# every message keeps its own length and its own reaction, the KeyUpdate comes last (a message ends on a record boundary before a key change, RFC 9846 4.6.3). One nonterminal per reaction class:
# no reply (tickets, KeyUpdate), the client's KeyUpdate (update_requested), the answer to a CertificateRequest (RFC 9846 4.6.2), both of them. A single message and a pure run of tickets keep their own rules above.
<sr_enc_post_run_k> ::= <rec_hdr_enc> <enc_post_run_k>
<enc_post_run_k> ::= <rbody_last> := protect(<inner_post_run_k>)
<inner_post_run_k> ::= <hs_new_session_ticket_13>+ <hs_key_update> <inner_type_handshake> <inner_pad> := unprotect(<enc_post_run_k>)
<sr_enc_post_run_kreq> ::= <rec_hdr_enc> <enc_post_run_kreq>
<enc_post_run_kreq> ::= <rbody_last> := protect(<inner_post_run_kreq>)
<inner_post_run_kreq> ::= <hs_new_session_ticket_13>+ <hs_key_update_req> <inner_type_handshake> <inner_pad> := unprotect(<enc_post_run_kreq>)
<sr_enc_post_run_c> ::= <rec_hdr_enc> <enc_post_run_c>
<enc_post_run_c> ::= <rbody_last> := protect(<inner_post_run_c>)
<inner_post_run_c> ::= (<hs_new_session_ticket_13>+ <hs_certificate_request_13> <hs_new_session_ticket_13>* <hs_key_update>? | <hs_certificate_request_13> <hs_new_session_ticket_13>+ <hs_key_update>? | <hs_certificate_request_13> <hs_key_update>) <inner_type_handshake> <inner_pad> := unprotect(<enc_post_run_c>)
<sr_enc_post_run_c_kreq> ::= <rec_hdr_enc> <enc_post_run_c_kreq>
<enc_post_run_c_kreq> ::= <rbody_last> := protect(<inner_post_run_c_kreq>)
<inner_post_run_c_kreq> ::= <hs_new_session_ticket_13>* <hs_certificate_request_13> <hs_new_session_ticket_13>* <hs_key_update_req> <inner_type_handshake> <inner_pad> := unprotect(<enc_post_run_c_kreq>)
# ---- received: NewSessionTicket (RFC 9846 4.6.1)
<sr_enc_new_session_ticket> ::= <rec_hdr_enc> <enc_nst>
<enc_nst> ::= <rbody_last> := protect(<inner_nst>)
<inner_nst> ::= <hs_new_session_ticket_13> <inner_type_handshake> <inner_pad> := unprotect(<enc_nst>)
<hs_new_session_ticket_13> ::= <ht_new_session_ticket> <hs_len> <ticket_lifetime> <ticket_age_add> <opaque8_in> <opaque16_nz> <ext_block_13>
<ticket_lifetime> ::= <byte>{4}
<ticket_age_add> ::= <byte>{4}
<opaque8_in> ::= <olen8_in> <blk64>{(n_(<olen8_in>)) // 64} <octet>{(n_(<olen8_in>)) % 64}
<olen8_in> ::= <byte>
<opaque16_in> ::= <olen16_in> <blk64>{(n_(<olen16_in>)) // 64} <octet>{(n_(<olen16_in>)) % 64}
<olen16_in> ::= <byte>{2}
# RFC 5246 7.4.2 ASN.1Cert<1..2^24-1>, RFC 9846 4.5.1 cert_data<1..2^24-1>, RFC 8446 4.6.1 ticket<1..2^16-1>, RFC 6066 8 OCSPResponse<1..2^24-1>: not empty
<opaque24_nz> ::= <olen24_nz> <blk64>{(n_(<olen24_nz>)) // 64} <octet>{(n_(<olen24_nz>)) % 64}
<olen24_nz> ::= b'\x00' (b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>)
<opaque16_nz> ::= <olen16_nz> <blk64>{(n_(<olen16_nz>)) // 64} <octet>{(n_(<olen16_nz>)) % 64}
<olen16_nz> ::= (b'\x00' rb'[\x01-\xff]' | rb'[\x01-\xff]' <byte>)
<opaque24_in> ::= <olen24_in> <blk64>{(n_(<olen24_in>)) // 64} <octet>{(n_(<olen24_in>)) % 64}
<olen24_in> ::= b'\x00' <byte>{2}
# ---- received: KeyUpdate (RFC 9846 4.6.3)
<sr_enc_key_update> ::= <rec_hdr_enc> <enc_ku>
<enc_ku> ::= <rbody_last> := protect(<inner_ku>)
<inner_ku> ::= <hs_key_update> <inner_type_handshake> <inner_pad> := unprotect(<enc_ku>)
<hs_key_update> ::= <ht_key_update> <hs_len> <key_update_request_other>
<ht_key_update> ::= b'\x18'
<key_update_request_other> ::= (b'\x00' | rb'[\x02-\xff]')
# RFC 9846 4.7.3 (C133): the KeyUpdate that answers the client's update_requested has request_update = update_not_requested
<sr_enc_key_update_reply> ::= <rec_hdr_enc> <enc_kur0>
<enc_kur0> ::= <rbody_last> := protect(<inner_kur0>)
<inner_kur0> ::= <hs_key_update_nr> <inner_type_handshake> <inner_pad> := unprotect(<enc_kur0>)
<hs_key_update_nr> ::= <ht_key_update> <hs_len> b'\x00'
<sr_enc_key_update_req> ::= <rec_hdr_enc> <enc_kur>
<enc_kur> ::= <rbody_last> := protect(<inner_kur>)
<inner_kur> ::= <hs_key_update_req> <inner_type_handshake> <inner_pad> := unprotect(<enc_kur>)
<hs_key_update_req> ::= <ht_key_update> <hs_len> b'\x01'
# ---- received: HelloRequest in a protected TLS 1.3 record (Mbed TLS renegotiate=1)
<sr_enc_hello_request_13> ::= <rec_hdr_enc> <enc_hr13>
<enc_hr13> ::= <rbody_last> := protect(<inner_hr13>)
<inner_hr13> ::= <hs_hello_request> <inner_type_handshake> <inner_pad> := unprotect(<enc_hr13>)
# ---- received: alerts (RFC 9846 6)
<sr_enc_alert_g> ::= (<Server:sr_enc_alert> | <sr_enc_alert_uc_cn>)
# RFC 9846 6.1 (C159 final decision): a user_canceled alert is followed by a close_notify alert: its own alternative, excluded from the generic protected alert
<sr_enc_alert_uc_cn> ::= <Server:sr_enc_alert_user_canceled> <Server:sr_enc_alert_close_notify>
<sr_enc_alert_user_canceled> ::= <rec_hdr_enc> <enc_alert_uc>
<enc_alert_uc> ::= <rbody_last> := protect(<inner_alert_uc>)
<inner_alert_uc> ::= <alert_level_any> <alert_desc_user_canceled> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_uc>)
<sr_enc_alert_fatal13> ::= <rec_hdr_enc> <enc_alert_f13>
<enc_alert_f13> ::= <rbody_last> := protect(<inner_alert_f13>)
<inner_alert_f13> ::= <alert_level_fatal> <alert_desc_err13> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_f13>)
<sr_enc_alert> ::= <rec_hdr_enc> <enc_alert>
<enc_alert> ::= <rbody_last> := protect(<inner_alert>)
# RFC 9846 6.2: every error alert is sent with AlertLevel=fatal (C157); 6.1 close_notify is a warning (C158); user_canceled and other descriptions: any level
<inner_alert> ::= (<alert_level_fatal> <alert_desc_err13> | <alert_level_warning> <alert_desc_close_notify> | <alert_level_any> <alert_desc_other13>) <inner_type_alert> <inner_pad> := unprotect(<enc_alert>)
<alert_desc_err13> ::= rb'[\x0a\x14\x16\x28\x2a\x2b\x2c\x2d\x2e\x2f\x30\x31\x32\x33\x46\x47\x50\x56\x6d\x6e\x70\x71\x73\x74\x75\x78]'
<alert_desc_other13> ::= rb'[\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20\x21\x22\x23\x24\x25\x26\x27\x34\x35\x36\x37\x38\x39\x3a\x3b\x3d\x3e\x3f\x40\x41\x42\x43\x44\x45\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f\x51\x52\x53\x54\x55\x57\x58\x59\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6f\x72\x76\x77\x79\x7a\x7b\x7c\x7d\x7e\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff]'
<sr_enc_alert_unexpected_message> ::= <rec_hdr_enc> <enc_alert_um>
<enc_alert_um> ::= <rbody_last> := protect(<inner_alert_um>)
<inner_alert_um> ::= <alert_level_fatal> <alert_desc_unexpected_message> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_um>)
<sr_enc_alert_illegal_parameter> ::= <rec_hdr_enc> <enc_alert_ip>  # [PFB-TLS-T6] see README.md
<enc_alert_ip> ::= <rbody_last> := protect(<inner_alert_ip>)  # [PFB-TLS-T6] see README.md
<inner_alert_ip> ::= <alert_level_fatal> <alert_desc_illegal_parameter> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_ip>)  # [PFB-TLS-T6] see README.md
where forall <m> in <sr_enc_alert_illegal_parameter>: tolerated("alert_description_differs")  # [PFB-TLS-T6] see README.md
<sr_alert_unexpected_message> ::= <rec_hdr_alert> <alert_level_fatal> <alert_desc_unexpected_message>
<sr_enc_alert_record_overflow> ::= <rec_hdr_enc> <enc_alert_ro>
<enc_alert_ro> ::= <rbody_last> := protect(<inner_alert_ro>)
<inner_alert_ro> ::= <alert_level_fatal> <alert_desc_record_overflow> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_ro>)
<sr_enc_alert_close_notify> ::= <rec_hdr_enc> <enc_alert_cn>
<enc_alert_cn> ::= <rbody_last> := protect(<inner_alert_cn>)
<inner_alert_cn> ::= <alert_level_warning> <alert_desc_close_notify> <inner_type_alert> <inner_pad> := unprotect(<enc_alert_cn>)
# ---- received: application data (RFC 9846 5)
<sr_enc_app_data> ::= <rec_hdr_enc> <enc_app>
<enc_app> ::= <rbody_last> := protect(<inner_app>)
<inner_app> ::= rb'[\x00-\xff]*\x17\x00*' := unprotect(<enc_app>)

# ---- sent: Finished (RFC 9846 4.4.4); verify_data = HMAC(finished_key, Transcript-Hash(handshake context))
<client_finished_trailing_record_13> ::= <sent_rec_hdr_enc> <enc_cfin_trail>
<enc_cfin_trail> ::= rb'[\x00-\xff]+' := protect(<inner_cfin_trail>)
<inner_cfin_trail> ::= <hs_cfin> <hs_partial_ku> <inner_type_handshake> <inner_pad_sent>
<hs_partial_ku> ::= <ht_key_update> b'\x00'
<client_finished_record_13> ::= <sent_rec_hdr_enc> <enc_cfin>
<enc_cfin> ::= rb'[\x00-\xff]+' := protect(<inner_cfin>)
<inner_cfin> ::= <hs_cfin> <inner_type_handshake> <inner_pad_sent>
<hs_cfin> ::= <ht_finished> <hs_len> <verify_data_13>
<verify_data_13> ::= rb'[\x00-\xff]+' := finished_verify_data()
# a Finished whose verify_data is wrong: RFC 9846 4.4.4 "Recipients of Finished messages MUST verify that the contents are correct and if incorrect MUST terminate the connection with a "decrypt_error" alert"
<client_finished_bad_record_13> ::= <sent_rec_hdr_enc> <enc_cfin_bad>
<enc_cfin_bad> ::= rb'[\x00-\xff]+' := protect(<inner_cfin_bad>)
<inner_cfin_bad> ::= <hs_cfin_bad> <inner_type_handshake> <inner_pad_sent>
<hs_cfin_bad> ::= <ht_finished> <hs_len> <verify_data_13_bad>
<verify_data_13_bad> ::= rb'[\x00-\xff]+' := bad_finished_verify_data()
# ---- sent: an empty Certificate (RFC 9846 4.4.2.4: a client without a certificate sends an empty certificate_list)
<client_certificate_empty_record_13> ::= <sent_rec_hdr_enc> <enc_ccert>
<enc_ccert> ::= rb'[\x00-\xff]+' := protect(<inner_ccert>)
<inner_ccert> ::= <hs_ccert> <inner_type_handshake> <inner_pad_sent>
<hs_ccert> ::= <ht_certificate> <hs_len> <cert_context_empty> <cert_list_empty>
<cert_context_empty> ::= b'\x00'
<client_certificate_finished_record_13> ::= <sent_rec_hdr_enc> <enc_ccertfin>
<enc_ccertfin> ::= rb'[\x00-\xff]+' := protect(<inner_ccertfin>)
<inner_ccertfin> ::= <hs_ccert> <hs_cfin_cc> <inner_type_handshake> <inner_pad_sent>
<hs_cfin_cc> ::= <ht_finished> <hs_len> <verify_data_13_cc>
<verify_data_13_cc> ::= rb'[\x00-\xff]+' := finished_verify_data_cert()
# RFC 9846 4.4.2: the Certificate of a post-handshake authentication echoes the context of the CertificateRequest
<client_certificate_pha_record_13> ::= <sent_rec_hdr_enc> <enc_ccert_pha>
<enc_ccert_pha> ::= rb'[\x00-\xff]+' := protect(<inner_ccert_pha>)
<inner_ccert_pha> ::= <hs_ccert_pha> <inner_type_handshake> <inner_pad_sent>
<hs_ccert_pha> ::= <ht_certificate> <hs_len> <cert_context_pha> <cert_list_empty>
# RFC 9846 4.4.2: the certificate_request_context of the reply is the one of the post-handshake CertificateRequest (the equality of the where; the layer beneath the grammar holds the parsed value)
<cert_context_pha> ::= <vlen8> <pha_ctx_value>
<pha_ctx_value> ::= rb'[\x00-\xff]+'
where forall <c> in <pha_ctx_value>: bytes(<c>) == pha_ctx_raw()
<cert_list_empty> ::= b'\x00\x00\x00'
# ---- sent: a Certificate with the client's own certificate and the CertificateVerify that proves its key (RFC 9846 4.4.2, 4.4.3)
<client_certificate_auth_record_13> ::= <sent_rec_hdr_enc> <enc_ccert_auth>
where forall <r> in <hs_ccert_auth>: cr13_ok(<r>)
<enc_ccert_auth> ::= rb'[\x00-\xff]+' := protect(<inner_ccert_auth>)
<inner_ccert_auth> ::= <hs_ccert_auth> <inner_type_handshake> <inner_pad_sent>
<hs_ccert_auth> ::= <ht_certificate> <hs_len> <cert_context_empty> <ccert13_list>
# RFC 9846 4.4.2, 4.4.3 (C116): the certificate of the client only after a CertificateRequest that lists ecdsa_secp256r1_sha256 (the predicate); the lists and their lengths are grammar structure, the generator only makes the DER
<ccert13_list> ::= <vlen24> <ccert13_entry>
<ccert13_entry> ::= <ccert13_data> <ccert13_ext_empty>
<ccert13_data> ::= <vlen24> <client_der_13>
<client_der_13> ::= rb'[\x00-\xff]+' := client_der_ecdsa()
<ccert13_ext_empty> ::= b'\x00\x00'
<client_certificate_auth_pha_record_13> ::= <sent_rec_hdr_enc> <enc_ccert_auth_pha>
where forall <r> in <hs_ccert_auth_pha>: cr13_ok(<r>)
<enc_ccert_auth_pha> ::= rb'[\x00-\xff]+' := protect(<inner_ccert_auth_pha>)
<inner_ccert_auth_pha> ::= <hs_ccert_auth_pha> <inner_type_handshake> <inner_pad_sent>
<hs_ccert_auth_pha> ::= <ht_certificate> <hs_len> <cert_context_pha> <ccert13_list>
<client_certificate_verify_record_13> ::= <sent_rec_hdr_enc> <enc_ccv>      # RFC 9846 4.4.3 (C116): it follows the Certificate of the client, which is sent only after a CertificateRequest that lists ecdsa_secp256r1_sha256
<client_certificate_verify_plain_record_13> ::= <sent_rec_hdr_enc> <enc_ccv>
<enc_ccv> ::= rb'[\x00-\xff]+' := protect(<inner_ccv>)
<inner_ccv> ::= <hs_ccv> <inner_type_handshake> <inner_pad_sent>
<hs_ccv> ::= <ht_certificate_verify> <hs_len> <ccv_signature>
<ccv_signature> ::= <sigscheme_ecdsa_p256> <ccv_sig_13>
<ccv_sig_13> ::= <vlen16> <ccv_sig_bytes_13>
<ccv_sig_bytes_13> ::= rb'[\x00-\xff]+' := client_sig_13()
<sigscheme_ecdsa_p256> ::= b'\x04\x03'
# a CertificateVerify whose signature is wrong in its last byte: RFC 9846 4.4.3 "If the verification fails, the receiver MUST terminate the handshake with a "decrypt_error" alert."
<client_certificate_verify_bad_record_13> ::= <sent_rec_hdr_enc> <enc_ccv_bad>
<enc_ccv_bad> ::= rb'[\x00-\xff]+' := protect(<inner_ccv_bad>)
<inner_ccv_bad> ::= <hs_ccv_bad> <inner_type_handshake> <inner_pad_sent>
<hs_ccv_bad> ::= <ht_certificate_verify> <hs_len> <ccv_signature_bad>
<ccv_signature_bad> ::= <sigscheme_ecdsa_p256> <ccv_sig_13_bad>
<ccv_sig_13_bad> ::= <vlen16> <ccv_sig_bytes_13_bad>
<ccv_sig_bytes_13_bad> ::= rb'[\x00-\xff]+' := client_sig_13_bad()
# RFC 9846 4.4.3 (C116): a CertificateVerify with a scheme label that the CertificateRequest does not list (the predicate picks one of the alternatives)
<client_certificate_verify_badscheme_record_13> ::= <sent_rec_hdr_enc> <enc_ccv_badscheme>
<enc_ccv_badscheme> ::= rb'[\x00-\xff]+' := protect(<inner_ccv_badscheme>)
<inner_ccv_badscheme> ::= <hs_ccv_badscheme> <inner_type_handshake> <inner_pad_sent>
<hs_ccv_badscheme> ::= <ht_certificate_verify> <hs_len> <ccv_signature_badscheme>
<ccv_signature_badscheme> ::= <sigscheme_other_13> <ccv_sig_13>
<sigscheme_other_13> ::= (b'\x08\x07' | b'\x08\x08' | b'\x08\x09' | b'\x08\x04' | b'\x08\x05' | b'\x08\x06' | b'\x06\x03' | b'\x05\x03' | b'\x02\x03' | b'\x02\x01' | b'\x04\x01' | b'\x05\x01' | b'\x06\x01' | b'\xfe\x00' | b'\xfe\x01')      # the last two are private-use code points (RFC 8446 4.2.3): no CertificateRequest lists them, so the filter scheme13_unlisted always has an alternative that satisfies it
where forall <x> in <sigscheme_other_13>: scheme13_unlisted(<x>)
# ---- sent: close_notify (RFC 9846 6.1)
<enc_close_notify_record_13> ::= <sent_rec_hdr_enc> <enc_ccn>
<enc_ccn> ::= rb'[\x00-\xff]+' := protect(<inner_ccn>)
<inner_ccn> ::= <alert_level_warning> <alert_desc_close_notify> <inner_type_alert> <inner_pad_sent>
# ---- sent: user_canceled (RFC 9846 6.1: MUST be followed by a close_notify)
<user_canceled_record_13> ::= <sent_rec_hdr_enc> <enc_cuc>
<enc_cuc> ::= rb'[\x00-\xff]+' := protect(<inner_cuc>)
<inner_cuc> ::= <alert_level_warning> <alert_desc_user_canceled> <inner_type_alert> <inner_pad_sent>
# ---- sent: KeyUpdate (RFC 9846 4.6.3)
<key_update_requested_record_13> ::= <sent_rec_hdr_enc> <enc_cku_req>
<enc_cku_req> ::= rb'[\x00-\xff]+' := protect(<inner_cku_req>)
<inner_cku_req> ::= <ht_key_update> <hs_len> <update_requested> <inner_type_handshake> <inner_pad_sent>
<key_update_not_requested_record_13> ::= <sent_rec_hdr_enc> <enc_cku_not>
<enc_cku_not> ::= rb'[\x00-\xff]+' := protect(<inner_cku_not>)
<inner_cku_not> ::= <ht_key_update> <hs_len> <update_not_requested> <inner_type_handshake> <inner_pad_sent>
<update_not_requested> ::= b'\x00'
<key_update_bad_record_13> ::= <sent_rec_hdr_enc> <enc_cku_bad>
<enc_cku_bad> ::= rb'[\x00-\xff]+' := protect(<inner_cku_bad>)
<inner_cku_bad> ::= <ht_key_update> <hs_len> <update_bad> <inner_type_handshake> <inner_pad_sent>
<update_bad> ::= rb'[\x02-\xff]'
<update_requested> ::= b'\x01'
# ---- sent: application data (RFC 9846 5.1: opaque content; protected under the application traffic keys)
<app_data_record_13> ::= <sent_rec_hdr_enc> <enc_capp>
<enc_capp> ::= rb'[\x00-\xff]+' := protect(<inner_capp>)
<inner_capp> ::= <app_payload> <inner_type_application_data> <inner_pad_sent>
# RFC 9846 5, RFC 5246 10: application data is opaque to the protocol; some servers (Mbed TLS ssl_server2) act on a line end only
<app_payload> ::= <app_text> | <app_text> <app_lf> | <app_lf> | <app_reauth>
<app_reauth> ::= b'**REAUTH**\n'                  # GnuTLS's example server answers this line with a post-handshake CertificateRequest (RFC 9846 4.6.2)
<app_text> ::= rb'[\x20-\x7e]{1,40}'
<app_lf> ::= b'\n'
# ---- sent: dummy change_cipher_spec of the middlebox compatibility mode (RFC 9846 D.4)
<client_ccs_record> ::= <rec_hdr_ccs_sent> <ccs_value>
<rec_hdr_ccs_sent> ::= <ct_change_cipher_spec> <ver_tls12> <rec_len>
<client_ccs_bad_record> ::= <rec_hdr_ccs_sent> <ccs_value_bad>
<ccs_value_bad> ::= rb'[\x00\x02-\xff]'
<client_ccs_protected_record_13> ::= <sent_rec_hdr_enc> <enc_cccs>
<enc_cccs> ::= rb'[\x00-\xff]+' := protect(<inner_cccs>)
<inner_cccs> ::= <ccs_value> <inner_type_ccs> <inner_pad_sent>
<inner_type_ccs> ::= b'\x14'

# ======================================================================================================================
# TLS 1.2 HANDSHAKE AFTER THE SERVER FLIGHT (RFC 5246 7.4.7-7.4.9, 6.2.3.3, RFC 5077 3.3)
# ======================================================================================================================
<sent_rec_hdr_hs12> ::= <ct_handshake> <ver_tls12> <rec_len>
<sent_rec_hdr_alert12> ::= <ct_alert> <ver_tls12> <rec_len>
<sent_rec_hdr_app12> ::= <ct_application_data> <ver_tls12> <rec_len>
# ---- sent: ClientKeyExchange (RFC 5246 7.4.7): the content depends on the key exchange algorithm
# ---- sent: Certificate with an empty certificate_list (RFC 5246 7.4.6: a client without a suitable certificate)
<client_certificate_empty_record_12> ::= <sent_rec_hdr_hs12> <hs_ccert12>
# TLS 1.2 client authentication (RFC 5246 7.4.6, 7.4.8): the client's certificate, and after the ClientKeyExchange the CertificateVerify over all handshake messages so far
<client_certificate_record_12> ::= <ccert12_record_body>
<ccert12_record_body> ::= <sent_rec_hdr_hs12> <hs_ccert12_auth>
# RFC 5246 7.4.6, 7.4.8 (C229, C230, C232, C233): the certificate is sent only after a CertificateRequest that lists the certificate type ecdsa_sign and the pair ecdsa_secp256r1_sha256 (the predicate
# of the where; without such a request the session takes another alternative: an empty Certificate, RFC 8422 3). Lists, lengths and scheme labels are grammar structure; the generators make the DER and the signature bytes only.
where forall <r> in <hs_ccert12_auth>: cr12_ok(<r>)
<hs_ccert12_auth> ::= <ht_certificate> <hs_len> <ccert12_list>
<ccert12_list> ::= <vlen24> <ccert12_entry>
<ccert12_entry> ::= <vlen24> <client_der_12>
<client_der_12> ::= rb'[\x00-\xff]+' := client_der_ecdsa()
<client_certificate_verify_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12>
<client_certificate_verify_plain_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12>
# requests that break the rules, each of its own (no reaction is mandatory by the spec: every reply is accepted): a certificate chain signed with a pair that the CertificateRequest does not list, a certificate
# whose key type is not in certificate_types, a CertificateVerify with a scheme that is not in the list
<client_certificate_badpair_record_12> ::= <sent_rec_hdr_hs12> <hs_ccert12_badpair>
<hs_ccert12_badpair> ::= <ht_certificate> <hs_len> <ccert12_list_badpair>
<ccert12_list_badpair> ::= <vlen24> <ccert12_entry_badpair>
<ccert12_entry_badpair> ::= <vlen24> <client_der_badpair>
<client_der_badpair> ::= rb'[\x00-\xff]+' := client_der_badpair()
<client_certificate_badtype_record_12> ::= <sent_rec_hdr_hs12> <hs_ccert12_badtype>
<hs_ccert12_badtype> ::= <ht_certificate> <hs_len> <ccert12_list_badtype>
<ccert12_list_badtype> ::= <vlen24> <ccert12_entry_badtype>
<ccert12_entry_badtype> ::= <vlen24> <client_der_badtype>
<client_der_badtype> ::= rb'[\x00-\xff]+' := client_der_badtype()
<client_certificate_rsa_record_12> ::= <sent_rec_hdr_hs12> <hs_ccert12_rsa>
<hs_ccert12_rsa> ::= <ht_certificate> <hs_len> <ccert12_list_rsa>
<ccert12_list_rsa> ::= <vlen24> <ccert12_entry_rsa>
<ccert12_entry_rsa> ::= <vlen24> <client_der_rsa>
<client_der_rsa> ::= rb'[\x00-\xff]+' := client_der_rsa()
# a CertificateVerify with the RSA key (scheme rsa_pkcs1_sha256), one with the label ecdsa_sha1 (RFC 9155 5) and one with a scheme that the CertificateRequest does not list
<client_certificate_verify_rsa_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12_rsa>
<hs_ccv12_rsa> ::= <ht_certificate_verify> <hs_len> <ccv12_signature_rsa>
<ccv12_signature_rsa> ::= <sigscheme_rsa_pkcs1_sha256> <ccv12_sig_rsa>
<ccv12_sig_rsa> ::= <vlen16> <ccv12_sig_bytes_rsa>
<ccv12_sig_bytes_rsa> ::= rb'[\x00-\xff]+' := client_sig_12_rsa()
<sigscheme_rsa_pkcs1_sha256> ::= b'\x04\x01'
<client_certificate_verify_sha1_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12_sha1>
<hs_ccv12_sha1> ::= <ht_certificate_verify> <hs_len> <ccv12_signature_sha1>
<ccv12_signature_sha1> ::= <sigscheme_ecdsa_sha1> <ccv12_sig_sha1>
<ccv12_sig_sha1> ::= <vlen16> <ccv12_sig_bytes_sha1>
<ccv12_sig_bytes_sha1> ::= rb'[\x00-\xff]+' := client_sig_12_sha1()
<sigscheme_ecdsa_sha1> ::= b'\x02\x03'
<client_certificate_verify_badscheme_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12_badscheme>
<hs_ccv12_badscheme> ::= <ht_certificate_verify> <hs_len> <ccv12_signature_badscheme>
<ccv12_signature_badscheme> ::= <sigscheme_other_12> <ccv12_sig>
<sigscheme_other_12> ::= (b'\x08\x07' | b'\x08\x08' | b'\x08\x09' | b'\x08\x04' | b'\x08\x05' | b'\x08\x06' | b'\x06\x03' | b'\x05\x03' | b'\x02\x01' | b'\x04\x01' | b'\x05\x01' | b'\x06\x01' | b'\x03\x03' | b'\x03\x01' | b'\xfe\x00' | b'\xfe\x01')      # the last two are private-use code points (RFC 8446 4.2.3): no CertificateRequest lists them, so the filter scheme12_unlisted always has an alternative that satisfies it
where forall <x> in <sigscheme_other_12>: scheme12_unlisted(<x>)
<hs_ccv12> ::= <ht_certificate_verify> <hs_len> <ccv12_signature>
<ccv12_signature> ::= <sigscheme_ecdsa_p256> <ccv12_sig>
<ccv12_sig> ::= <vlen16> <ccv12_sig_bytes>
<ccv12_sig_bytes> ::= rb'[\x00-\xff]+' := client_sig_12()
<client_certificate_verify_bad_record_12> ::= <sent_rec_hdr_hs12> <hs_ccv12_bad>
<hs_ccv12_bad> ::= <ht_certificate_verify> <hs_len> <ccv12_signature_bad>
<ccv12_signature_bad> ::= <sigscheme_ecdsa_p256> <ccv12_sig_bad>
<ccv12_sig_bad> ::= <vlen16> <ccv12_sig_bytes_bad>
<ccv12_sig_bytes_bad> ::= rb'[\x00-\xff]+' := client_sig_12_bad()
<hs_ccert12> ::= <ht_certificate> <hs_len> <cert_list_empty>
<cke_ecdhe_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe>                            # RFC 8422 5.7: ECPoint <1..2^8-1>
<hs_cke_ecdhe> ::= <ht_client_key_exchange> <hs_len> <cke_ecdh_public>
<cke_ecdh_public> ::= <vlen8> <ecdh_point>
<ecdh_point> ::= rb'[\x00-\xff]+' := gen_ecdh_point()
# RFC 4279 2: the PSK ClientKeyExchange is the psk_identity<0..2^16-1>; RFC 5489 2: ECDHE_PSK adds the ECPoint (RFC 4279 5.1: the identity is UTF-8)
<cke_psk_record> ::= <sent_rec_hdr_hs12> <hs_cke_psk>
<hs_cke_psk> ::= <ht_client_key_exchange> <hs_len> <psk_identity_known>
<psk_identity_known> ::= <vlen16> <psk_identity_known_octets>
<psk_identity_known_octets> ::= b'Client_identity'
<cke_ecdhe_psk_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_psk>
<hs_cke_ecdhe_psk> ::= <ht_client_key_exchange> <hs_len> <psk_identity_known> <cke_ecdh_public>
<cke_psk_long_record> ::= <sent_rec_hdr_hs12> <hs_cke_psk_long>
<hs_cke_psk_long> ::= <ht_client_key_exchange> <hs_len> <psk_identity_long>
<psk_identity_long> ::= <vlen16> <psk_identity_long_octets>
<psk_identity_long_octets> ::= rb'long_identity_x{114}'
<cke_ecdhe_psk_plain_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_psk_plain>
<hs_cke_ecdhe_psk_plain> ::= <ht_client_key_exchange> <hs_len> <psk_identity_known>
<cke_ecdhe_psk_long_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_psk_long>
<hs_cke_ecdhe_psk_long> ::= <ht_client_key_exchange> <hs_len> <psk_identity_long> <cke_ecdh_public>
<cke_psk_badid_record> ::= <sent_rec_hdr_hs12> <hs_cke_psk_badid>
<hs_cke_psk_badid> ::= <ht_client_key_exchange> <hs_len> <psk_identity_unknown>
<psk_identity_unknown> ::= <vlen16> <psk_identity_unknown_octets>
# RFC 4279 5.1: psk_identity is UTF-8 encoded; 5.3: identities of up to 128 octets. The identities of the requests of the second kind (<ex_kex_psk_badid_12>, <ex_kex_ecdhe_psk_badid_12>) are built from the grammar, none is a configured one:
# an ASCII identity that starts with 'u' (the configured identities start with 'C' and 'l'), or UTF-8 text with at least one non-ASCII character (the character classes are RFC 3629 3); the two forms are disjoint (every identity has one derivation)
<psk_identity_unknown_octets> ::= <psk_unknown_ascii> | <psk_unknown_utf8>
<psk_unknown_ascii> ::= b'u' <psk_ascii_blk>{0,1} <psk_ascii_char>{0,63}                  # 1..128 octets
<psk_ascii_blk> ::= rb'[a-z0-9_-]{64}'
<psk_ascii_char> ::= rb'[a-z0-9_-]'
<psk_unknown_utf8> ::= <utf8_ascii_char>{0,16} <utf8_nonascii_char> <utf8_char>{0,20}     # at most 16 + 4 + 80 = 100 octets
<utf8_char> ::= <utf8_ascii_char> | <utf8_nonascii_char>
<utf8_ascii_char> ::= rb'[\x20-\x7e]'
<utf8_nonascii_char> ::= <utf8_2> | <utf8_3_e0> | <utf8_3> | <utf8_3_ed> | <utf8_4_f0> | <utf8_4> | <utf8_4_f4>
<utf8_2> ::= rb'[\xc2-\xdf][\x80-\xbf]'
<utf8_3_e0> ::= rb'\xe0[\xa0-\xbf][\x80-\xbf]'
<utf8_3> ::= rb'[\xe1-\xec\xee\xef][\x80-\xbf][\x80-\xbf]'
<utf8_3_ed> ::= rb'\xed[\x80-\x9f][\x80-\xbf]'
<utf8_4_f0> ::= rb'\xf0[\x90-\xbf][\x80-\xbf][\x80-\xbf]'
<utf8_4> ::= rb'[\xf1-\xf3][\x80-\xbf][\x80-\xbf][\x80-\xbf]'
<utf8_4_f4> ::= rb'\xf4[\x80-\x8f][\x80-\xbf][\x80-\xbf]'
# a psk_identity that is NOT valid UTF-8 (breaks the MUST of RFC 4279 5.1): ASCII, then one invalid sequence (each form its own nonterminal), then ASCII; the spec makes no reaction mandatory, every reply is accepted
<cke_psk_badutf8_record> ::= <sent_rec_hdr_hs12> <hs_cke_psk_badutf8>
<hs_cke_psk_badutf8> ::= <ht_client_key_exchange> <hs_len> <psk_identity_badutf8>
<psk_identity_badutf8> ::= <vlen16> <psk_identity_badutf8_octets>
<psk_identity_badutf8_octets> ::= <utf8_ascii_char>{0,8} <utf8_invalid> <utf8_ascii_char>{0,8}
<utf8_invalid> ::= <utf8_lone_continuation> | <utf8_overlong> | <utf8_invalid_lead> | <utf8_truncated> | <utf8_surrogate> | <utf8_above_max>
<utf8_lone_continuation> ::= rb'[\x80-\xbf]'
<utf8_overlong> ::= rb'[\xc0\xc1][\x80-\xbf]'
<utf8_invalid_lead> ::= rb'[\xf8-\xff]'
<utf8_truncated> ::= rb'[\xc2-\xdf]'
<utf8_surrogate> ::= rb'\xed[\xa0-\xbf][\x80-\xbf]'
<utf8_above_max> ::= rb'\xf4[\x90-\xbf][\x80-\xbf][\x80-\xbf]'
<cke_ecdhe_psk_badutf8_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_psk_badutf8>
<hs_cke_ecdhe_psk_badutf8> ::= <ht_client_key_exchange> <hs_len> <psk_identity_badutf8> <cke_ecdh_public>
<cke_ecdhe_psk_badid_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_psk_badid>
<hs_cke_ecdhe_psk_badid> ::= <ht_client_key_exchange> <hs_len> <psk_identity_unknown> <cke_ecdh_public>
# RFC 5246 7.4.7.2: the client's Diffie-Hellman public value Yc = g^x mod p, opaque dh_Yc<1..2^16-1>; 7.4.7.1: the EncryptedPreMasterSecret under the server's RSA key, opaque<0..2^16-1>
# both key exchanges frame the value as an opaque<..2^16-1> vector: the same rule, the generator follows the negotiated suite
<cke_other_record> ::= <cke_other_record_body>
<cke_other_record_body> ::= <sent_rec_hdr_hs12> <hs_cke_other>
<hs_cke_other> ::= <ht_client_key_exchange> <hs_len> <cke_other_public>
<cke_other_public> ::= <vlen16> <other_kx_value>
<other_kx_value> ::= rb'[\x00-\xff]+' := gen_other_kx_value()
<cke_ecdhe_badpoint_record> ::= <sent_rec_hdr_hs12> <hs_cke_ecdhe_badpoint>
<hs_cke_ecdhe_badpoint> ::= <ht_client_key_exchange> <hs_len> <cke_ecdh_public_bad>
<cke_ecdh_public_bad> ::= <vlen8> <ecdh_point_bad>
<ecdh_point_bad> ::= rb'[\x00-\xff]+' := gen_ecdh_point_bad()
# ---- sent: Finished, protected under the new connection state (RFC 5246 7.4.9; verify_data_length 12)
<finished_record_12> ::= <sent_rec_hdr_hs12> <enc_cfin12>
<enc_cfin12> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_cfin12>)
<inner_cfin12> ::= <hs_cfin12>
<hs_cfin12> ::= <ht_finished> <hs_len> <verify_data_12>
<verify_data_12> ::= rb'[\x00-\xff]{12}' := finished_verify_12()
# RFC 5246 7.4.9: the Finished verify_data is checked by the recipient (a wrong value is a fatal decrypt_error)
<finished_bad_record_12> ::= <sent_rec_hdr_hs12> <enc_cfin12_bad>
<enc_cfin12_bad> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_cfin12_bad>)
<inner_cfin12_bad> ::= <hs_cfin12_bad>
<hs_cfin12_bad> ::= <ht_finished> <hs_len> <verify_data_12_bad>
<verify_data_12_bad> ::= rb'[\x00-\xff]{12}' := bad_finished_verify_12()
# ---- sent: application data and closure (RFC 5246 10, 7.2.1)
<app_data_record_12> ::= <sent_rec_hdr_app12> <enc_capp12>
<enc_capp12> ::= rb'[\x00-\xff]+' := protect12_app(<inner_capp12>)
<inner_capp12> ::= <app_payload>
# RFC 5246 6.2.3.2 / 7.2.2 (C195, C196, C203): a CBC record whose padding bytes are not all equal to padding_length, or whose fragment is not a multiple of the block size: the receiver MUST send a fatal bad_record_mac
# alert (the layer beneath the grammar builds the record from the cipher of the negotiated suite; an AEAD suite gets a damaged tag, which draws the same alert)
<cbc_bad_padding_record_12> ::= <sent_rec_hdr_app12> <enc_cbadpad12>
<enc_cbadpad12> ::= rb'[\x00-\xff]+' := protect12_app_badpad(<inner_cbadpad12>)
<inner_cbadpad12> ::= <app_payload>
<cbc_bad_length_record_12> ::= <sent_rec_hdr_app12> <enc_cbadlen12>
<enc_cbadlen12> ::= rb'[\x00-\xff]+' := protect12_app_badlen(<inner_cbadlen12>)
<inner_cbadlen12> ::= <app_payload>
<cbc_bad_mac_record_12> ::= <sent_rec_hdr_app12> <enc_cbadmac12>
<enc_cbadmac12> ::= rb'[\x00-\xff]+' := protect12_app_badmac(<inner_cbadmac12>)
<inner_cbadmac12> ::= <app_payload>
<enc_no_renegotiation_record_12> ::= <sent_rec_hdr_alert12> <enc_nr12>
<enc_nr12> ::= rb'[\x00-\xff]+' := protect12_alert(<inner_nr12>)
<inner_nr12> ::= <alert_level_warning> <alert_desc_no_renegotiation>
# a renegotiation ClientHello (RFC 5746 3.5: renegotiation_info carries the client verify_data of the previous handshake; no SCSV)
<renegotiation_ch_record_12> ::= <sent_rec_hdr_hs12> <enc_reneg_ch12>
<enc_reneg_ch12> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_reneg_ch12>)
<inner_reneg_ch12> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <sid_empty> <ch_suites_12_same> <ch_compression_methods> <ch_extensions_12_reneg>
# ALPN is offered again (RFC 7301 3.1: a server answers with the extension only to a ClientHello that carries it)
<ch_extensions_12_reneg> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_alpn> <ch_ext_renegotiation_info_reneg> <ch_ext_extended_master_secret>
<ch_ext_renegotiation_info_reneg> ::= <et_renegotiation_info> <ext_len> <renegotiated_connection_reneg>
<renegotiated_connection_reneg> ::= <vlen8> <reneg_verify_data>
<reneg_verify_data> ::= rb'[\x00-\xff]{12}' := client_verify_data_12()
<renegotiation_resume_ch_record_12> ::= <sent_rec_hdr_hs12> <enc_reneg_resume_ch12>
<enc_reneg_resume_ch12> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_reneg_resume_ch12>)
<inner_reneg_resume_ch12> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <sid_resume> <ch_suites_12_resume> <ch_compression_methods> <ch_extensions_12_reneg>
<sid_resume> ::= b'\x20' <sid_resume_data>      # the session id of the session (RFC 5246 7.3) after an ECDHE connection; a random one otherwise (PSK, DH, TLS 1.3 connections: the flights after the ServerHello that the grammar knows are the certificate ones), which the server does not know and answers with a full handshake
<sid_resume_data> ::= rb'[\x00-\xff]{32}' := session_id_12()
# TODO: the renegotiation ClientHellos (<inner_reneg_ch12>, <inner_reneg_ch13>, the bad ones) offer only the cipher suite of the session (RFC 5246 7.3 lets a client offer any suites; after a connection that is not an ECDHE one the suite TLS_NULL_WITH_NULL_NULL, which no server negotiates, see session_suite): the wolfSSL example server (5.7.6) switches to the block-cipher mode of the newly selected suite for the records of its renegotiation flight while it still uses the keys of the
# old connection state (observed: AES-GCM connection, every record of the flight 16 octets long multiples as for CBC, none decrypts under the current state), so a renegotiation that changes between an AEAD and a CBC suite cannot be continued;
# left out: other offered suites (and a renegotiation that continues after a PSK, DH or TLS 1.3 connection: the flight rules know only ECDHE ServerHellos and certificate flights). Nearest: <ch_suites_12_same>.
<ch_suites_12_same> ::= <vlen16> <cs_resume>
<ch_suites_12_same_scsv> ::= <vlen16> <cs_resume> <cipher_suite_scsv>
<ch_suites_12_resume> ::= <vlen16> <cs_resume> <cipher_suite_12_ecc>{0,2}
<cs_resume> ::= rb'[\x00-\xff]{2}' := session_suite_12()      # the cipher suite of the session (RFC 5246 7.3: a resumed session keeps its suite)
<renegotiation_ch13_record_12> ::= <sent_rec_hdr_hs12> <enc_reneg_ch13>
<enc_reneg_ch13> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_reneg_ch13>)
<inner_reneg_ch13> ::= <ht_client_hello> <hs_len> <ch_legacy_version> <random32> <sid_empty> <ch_suites_reneg13> <ch_compression_methods> <ch_extensions_reneg13>
<ch_suites_reneg13> ::= <vlen16> <cs_TLS_AES_128_GCM_SHA256> <cs_resume>
<ch_extensions_reneg13> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_alpn> <ch_ext_supported_versions_13_12> <ch_ext_key_share> <ch_ext_renegotiation_info_reneg> <ch_ext_extended_master_secret>
<ch_ext_supported_versions_13_12> ::= <et_supported_versions> <ext_len> <sv_list_13_12>
<sv_list_13_12> ::= <vlen8> <ver_tls13> <ver_tls12>
<renegotiation_bad_ch_record_12> ::= <sent_rec_hdr_hs12> <enc_reneg_bad_ch12>
<enc_reneg_bad_ch12> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_reneg_bad_ch12>)
<inner_reneg_bad_ch12> ::= <ht_client_hello> <hs_len> <ch_body_12_reneg_bad>
<ch_body_12_reneg_bad> ::= (<ch_legacy_version> <random32> <sid_empty> <ch_suites_12_same> <ch_compression_methods> <ch_extensions_12_reneg_wrong>
                          | <ch_legacy_version> <random32> <sid_empty> <ch_suites_12_same_scsv> <ch_compression_methods> <ch_extensions_12_reneg>
                          | <ch_legacy_version> <random32> <sid_empty> <ch_suites_12_same> <ch_compression_methods> <ch_extensions_12_no_reneg>)
<ch_extensions_12_reneg_wrong> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_alpn> <ch_ext_renegotiation_info_wrong> <ch_ext_extended_master_secret>
<ch_ext_renegotiation_info_wrong> ::= <et_renegotiation_info> <ext_len> <renegotiated_connection_wrong>
<renegotiated_connection_wrong> ::= <vlen8> <random12>
<random12> ::= rb'[\x00-\xff]{12}'
<ch_extensions_12_no_reneg> ::= <vlen16> <ch_ext_supported_groups> <ch_ext_ec_point_formats> <ch_ext_signature_algorithms> <ch_ext_alpn> <ch_ext_extended_master_secret>
# the second handshake of a renegotiation (see <rep_renegotiation_12>): server messages under the current protection, client messages protected under the old write state
<sr_enc_sh12r> ::= <rec_hdr_enc12_hs> <enc_sh12r>
<enc_sh12r> ::= <rbody_last> := protect12_hs(<inner_sh12r>)
<inner_sh12r> ::= <hs_server_hello_12_reneg> := unprotect(<enc_sh12r>)
# a ServerHello of the second handshake: any suite a TLS 1.2 server may select (an abbreviated handshake keeps the suite of the session, and that may be a PSK one); the classes are the disjoint suite classes of the other ServerHello rules
<hs_server_hello_12_reneg> ::= <ht_server_hello> <hs_len> <sh_version_any> <sh12_random> <opaque8> <cipher_suite_12_reneg_any> <comp_method_any> <sh12_extensions>?
<cipher_suite_12_reneg_any> ::= <cipher_suite_12_protected_any> | <cipher_suite_12_other_any> | <cipher_suite_12_nocert_any>
<sr_enc_cert12r> ::= <rec_hdr_enc12_hs> <enc_cert12r>
<enc_cert12r> ::= <rbody_last> := protect12_hs(<inner_cert12r>)
<inner_cert12r> ::= <hs_certificate_12> := unprotect(<enc_cert12r>)
<sr_enc_ske12r> ::= <rec_hdr_enc12_hs> <enc_ske12r>
<enc_ske12r> ::= <rbody_last> := protect12_hs(<inner_ske12r>)
<inner_ske12r> ::= <hs_ske_ecdhe> := unprotect(<enc_ske12r>)
<sr_enc_cr12r> ::= <rec_hdr_enc12_hs> <enc_cr12r>
<enc_cr12r> ::= <rbody_last> := protect12_hs(<inner_cr12r>)
<inner_cr12r> ::= <hs_certificate_request_12> := unprotect(<enc_cr12r>)
<sr_enc_shd12r> ::= <rec_hdr_enc12_hs> <enc_shd12r>
<enc_shd12r> ::= <rbody_last> := protect12_hs(<inner_shd12r>)
<inner_shd12r> ::= <hs_server_hello_done> := unprotect(<enc_shd12r>)
<sr_enc_ccs_12r> ::= <rec_hdr_enc12_ccs> <enc_ccs12r>
<enc_ccs12r> ::= <rbody_last> := protect12_ccs(<inner_ccs12r>)
<inner_ccs12r> ::= <ccs_value> := unprotect(<enc_ccs12r>)
<rec_hdr_enc12_ccs> ::= <ct_change_cipher_spec> <rec_version_any> <rec_len>
<cke_reneg_record_12> ::= <sent_rec_hdr_hs12> <enc_cke12r>
<enc_cke12r> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_cke12r>)
<inner_cke12r> ::= <hs_cke_ecdhe>
<client_certificate_empty_reneg_record_12> ::= <sent_rec_hdr_hs12> <enc_ccert12r>
<enc_ccert12r> ::= rb'[\x00-\xff]+' := protect12_hs(<inner_ccert12r>)
<inner_ccert12r> ::= <hs_ccert12>
<client_ccs_reneg_record_12> ::= <rec_hdr_ccs_sent> <enc_cccs12r>
<enc_cccs12r> ::= rb'[\x00-\xff]+' := protect12_ccs(<inner_cccs12r>)
<inner_cccs12r> ::= <ccs_value>
<enc_close_notify_record_12> ::= <sent_rec_hdr_alert12> <enc_ccn12>
<enc_ccn12> ::= rb'[\x00-\xff]+' := protect12_alert(<inner_ccn12>)
<inner_ccn12> ::= <alert_level_warning> <alert_desc_close_notify>
<enc_user_canceled_record_12> ::= <sent_rec_hdr_alert12> <enc_cuc12>
<enc_cuc12> ::= rb'[\x00-\xff]+' := protect12_alert(<inner_cuc12>)
<inner_cuc12> ::= <alert_level_warning> <alert_desc_user_canceled>
# a record that fails the integrity check (RFC 5246 6.2.3.3: "bad_record_mac")
<garbage_record_12> ::= <sent_rec_hdr_app12> <garbage_fragment_12>
<garbage_fragment_12> ::= rb'[\x00-\xff]{24,64}'
# ---- received: NewSessionTicket (RFC 5077 3.3)
<sr_new_session_ticket_12> ::= <rec_hdr_hs> <hs_new_session_ticket_12>
<hs_new_session_ticket_12> ::= <ht_new_session_ticket> <hs_len> <ticket_lifetime> <opaque16>
# ---- received: protected records of a TLS 1.2 connection (RFC 5246 6.2.3): the record type is visible
<rec_hdr_enc12_hs> ::= <ct_handshake> <rec_version_any> <rec_len>
<rec_hdr_enc12_alert> ::= <ct_alert> <rec_version_any> <rec_len>
<rec_hdr_enc12_app> ::= <ct_application_data> <rec_version_any> <rec_len>
<sr_enc_finished_12> ::= <rec_hdr_enc12_hs> <enc_fin12>
<enc_fin12> ::= <rbody_last> := protect12_hs(<inner_fin12>)
<inner_fin12> ::= <hs_finished_12> := unprotect(<enc_fin12>)
<hs_finished_12> ::= <ht_finished> <hs_len> <verify_data_12_any>
<verify_data_12_any> ::= rb'[\x00-\xff]{12}'
<sr_enc_hello_request_12> ::= <rec_hdr_enc12_hs> <enc_hr12>
<enc_hr12> ::= <rbody_last> := protect12_hs(<inner_hr12>)
<inner_hr12> ::= <hs_hello_request> := unprotect(<enc_hr12>)
<hs_hello_request> ::= <ht_hello_request> b'\x00\x00\x00'                 # RFC 5246 7.4.1.1: struct { } HelloRequest
# F43, F44, F50, F51, F89, F90 (RFC 5246 7.2.1, 7.2.2, 7.4.1.1): in every TLS 1.2 handshake and connected state the server may send a warning alert that does not close the connection (every description but
# close_notify); a fatal alert and close_notify close it. The prefix takes the warning alerts (plaintext before the server's ChangeCipherSpec, protected after it), the closing replies start with an alert that
# closes, so no sequence parses two ways. The HelloRequest (RFC 5246 7.4.1.1) stays in the prefix.
<unsol_pt_12> ::= (<Server:sr_hello_request> | <Server:sr_alert_warn_12>)
<unsol_enc_12> ::= (<Server:sr_enc_hello_request_12> | <Server:sr_enc_alert_warn_12>)
<rep_closing_12p> ::= ((<Server:sr_alert_end_12> | <Server:sr_enc_alert_12>) (<Server:sr_alert> | <Server:sr_enc_alert_12>)*)? <Server:sr_connection_closed>
<rep_closing_12e> ::= ((<Server:sr_alert> | <Server:sr_enc_alert_end_12>) (<Server:sr_alert> | <Server:sr_enc_alert_12>)*)? <Server:sr_connection_closed>
<sr_alert_warn_12> ::= <rec_hdr_alert> <alert_level_warning> <alert_desc_not_close_notify>
<sr_alert_end_12> ::= <rec_hdr_alert> (<alert_level_not_warning> <alert_desc_any> | <alert_level_warning> <alert_desc_close_notify>)
<alert_level_not_warning> ::= rb'[\x00\x02-\xff]'
<alert_desc_not_close_notify> ::= rb'[\x01-\x14\x16-\x28\x2a-\x3b\x3d-\xff]'
<sr_enc_alert_warn_12> ::= <rec_hdr_enc12_alert> <enc_alert12w>
<enc_alert12w> ::= <rbody_last> := protect12_alert(<inner_alert12w>)
<inner_alert12w> ::= <alert_level_warning> <alert_desc_not_close_notify> := unprotect(<enc_alert12w>)
<sr_enc_alert_end_12> ::= <rec_hdr_enc12_alert> <enc_alert12n>
<enc_alert12n> ::= <rbody_last> := protect12_alert(<inner_alert12n>)
<inner_alert12n> ::= (<alert_level_not_warning> <alert_desc_any> | <alert_level_warning> <alert_desc_close_notify>) := unprotect(<enc_alert12n>)
<sr_enc_alert_12> ::= <rec_hdr_enc12_alert> <enc_alert12>
<sr_enc_alert_bad_record_mac_12> ::= <rec_hdr_enc12_alert> <enc_alert12_brm>
<enc_alert12_brm> ::= <rbody_last> := protect12_alert(<inner_alert12_brm>)
<inner_alert12_brm> ::= <alert_level_fatal> <alert_desc_bad_record_mac> := unprotect(<enc_alert12_brm>)
<enc_alert12> ::= <rbody_last> := protect12_alert(<inner_alert12>)
<inner_alert12> ::= <alert_level_any> <alert_desc_any> := unprotect(<enc_alert12>)
<sr_enc_app_data_12> ::= <rec_hdr_enc12_app> <enc_app12>
<enc_app12> ::= <rbody_last> := protect12_app(<inner_app12>)
<inner_app12> ::= rb'[\x00-\xff]*' := unprotect(<enc_app12>)      # RFC 5246 6.2.1: zero-length fragments of application data may be sent

# ======================================================================================================================
# LENGTH CONSTRAINTS: each length field equals the length of what it prefixes (RFC 5246 4.3, 6.2.1, 7.4; RFC 9846 3.4, 4)
# ======================================================================================================================
where forall <v> in <hs_len_split>: bytes(<v>) == split_hs_len(<v>)
where forall <v> in <hs_len_cke_split>: bytes(<v>) == split_cke_len(<v>)
where forall <v> in <cke_split_olen>: bytes(<v>) == split_cke_olen(<v>)
where forall <v> in <vlen8>: bytes(<v>) == u8(len(bytes(<v>.parent)) - 1)
where forall <v> in <vlen16>: bytes(<v>) == u16(len(bytes(<v>.parent)) - 2)
where forall <v> in <vlen16_nz>: bytes(<v>) == u16(len(bytes(<v>.parent)) - 2)
where forall <v> in <vlen16_hrr3>: bytes(<v>) == u16(len(bytes(<v>.parent)) - 2)
where forall <v> in <vlen16_small>: bytes(<v>) == u16(len(bytes(<v>.parent)) - 2)
where forall <v> in <rec_len>: bytes(<v>) == u16(len(bytes(<v>.parent.parent)) - 5)
where forall <v> in <vlen24>: bytes(<v>) == u24(len(bytes(<v>.parent)) - 3)
where forall <v> in <hs_len>: bytes(<v>) == u24(len(bytes(<v>.parent)) - 4)
where forall <v> in <ext_len>: bytes(<v>) == u16(len(bytes(<v>.parent)) - 4)

# RFC 9846 4.2.8 / 4.1.4: the second ClientHello's key_share carries exactly the group the HelloRetryRequest selected.

# Checks of the server's messages against the ClientHello and the session (RFC 9846 4.1.3, 4.1.4, 4.2.3, 4.3, 4.4, 4.7.1; RFC 5246 7.4):
# cipher_suite and extensions offered, session id echoed, key_share group, selected version, downgrade sentinel, certificate rules,
# CertificateVerify / ServerKeyExchange signatures, Finished verify_data (see T13.audit in the layer beneath the grammar).
where forall <m> in <sr_server_hello_13>: audit_ok("sh13", <m>)
where forall <m> in <sr_server_hello_13_psk>: audit_ok("sh13", <m>)
where forall <m> in <sr_hello_retry_request>: audit_ok("hrr", <m>)
where forall <m> in <sr_hello_retry_request_sid>: audit_ok("hrr", <m>)
where forall <m> in <sr_hello_retry_request_cookie>: audit_ok("hrr", <m>)
where forall <m> in <sr_hello_retry_request_cookie_sid>: audit_ok("hrr", <m>)
where forall <m> in <sr_hello_retry_request_cookie_only>: audit_ok("hrr", <m>)
where forall <m> in <sr_hello_retry_request_cookie_only_sid>: audit_ok("hrr", <m>)
where forall <m> in <sr_server_hello_12_aead>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_other>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_ecdh>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_ecdh_ns>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_nocert>: audit_ok("sh12", <m>)
# RFC 5246 7.2.2 (C202): the alert before an immediate close is fatal (or close_notify); RFC 9846 6.1 (C159): a user_canceled alert is followed by close_notify before the close
where forall <m> in <sr_connection_closed>: audit_ok("closing", <m>)
# RFC 9846 4.7.3 (C133): a server that was asked to update (update_requested) MUST send its KeyUpdate before its next application data record
where forall <m> in <sr_enc_app_data>: audit_ok("ku133", <m>)
where forall <m> in <sr_enc_alert>: audit_ok("ccs13", <m>)
where forall <m> in <sr_enc_alert_user_canceled>: audit_ok("ccs13", <m>)
where forall <m> in <sr_enc_alert_fatal13>: audit_ok("ccs13", <m>)
where forall <m> in <sr_alert>: audit_ok("ccs13", <m>)
where forall <m> in <sr_alert_warn_12>: audit_ok("ccs13", <m>)
where forall <m> in <sr_alert_end_12>: audit_ok("ccs13", <m>)
where forall <m> in <sr_server_hello_12_aead_ns>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_aead_dg>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_other_ns>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_other_dg>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_nocert_ns>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_nocert_dg>: audit_ok("sh12", <m>)
where forall <m> in <sr_enc_encrypted_extensions>: audit_ok("ee", <m>) and audit_ok("ccs13", <m>)
where forall <m> in <sr_enc_certificate_request>: audit_ok("cr13", <m>)
where forall <m> in <sr_enc_certificate>: audit_ok("cert13", <m>)
where forall <m> in <sr_enc_certificate_verify>: audit_ok("cv13", <m>)
where forall <m> in <sr_enc_finished>: audit_ok("fin13", <m>)
where forall <m> in <sr_enc_flight_whole>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>) and audit_ok("fin13", <m>)
where forall <m> in <sr_enc_flight_part>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>)
where forall <m> in <sr_enc_new_session_ticket>: audit_ok("nst13", <m>)
where forall <m> in <sr_enc_run_EC>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cert13", <m>)
where forall <m> in <sr_enc_run_CV>: audit_ok("cert13", <m>) and audit_ok("cv13", <m>)
where forall <m> in <sr_enc_run_CVF>: audit_ok("cert13", <m>) and audit_ok("cv13", <m>) and audit_ok("fin13", <m>)
where forall <m> in <sr_enc_run_VF>: audit_ok("cv13", <m>) and audit_ok("fin13", <m>)
where forall <m> in <sr_enc_run_ER>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cr13", <m>)
where forall <m> in <sr_enc_run_ERC>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cr13", <m>) and audit_ok("cert13", <m>)
where forall <m> in <sr_enc_run_ERCV>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cr13", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>)
where forall <m> in <sr_enc_run_ERCVF>: audit_ok("ccs13", <m>) and audit_ok("ee", <m>) and audit_ok("cr13", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>) and audit_ok("fin13", <m>)
where forall <m> in <sr_enc_run_RC>: audit_ok("cr13", <m>) and audit_ok("cert13", <m>)
where forall <m> in <sr_enc_run_RCV>: audit_ok("cr13", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>)
where forall <m> in <sr_enc_run_RCVF>: audit_ok("cr13", <m>) and audit_ok("cert13", <m>) and audit_ok("cv13", <m>) and audit_ok("fin13", <m>)
where forall <m> in <sr_enc_new_session_tickets>: audit_ok("nst13", <m>)
where forall <m> in <sr_enc_post_run_k>: audit_ok("nst13", <m>)
where forall <m> in <sr_enc_post_run_kreq>: audit_ok("nst13", <m>)
where forall <m> in <sr_enc_post_run_c>: audit_ok("cr13", <m>) and audit_ok("nst13", <m>)
where forall <m> in <sr_enc_post_run_c_kreq>: audit_ok("cr13", <m>) and audit_ok("nst13", <m>)
where forall <m> in <sr_server_hello_done>: audit_ok("mfl", <m>)
where forall <m> in <sr_server_hello_done_split>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_request_12_split>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_request_12_split>: audit_ok("cr12", <m>)
where forall <s> in <sr_certificate_request_12_split>: split_ok(<s>)
where forall <m> in <sr_certificate_12>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_12_split>: audit_ok("mfl", <m>)
where forall <m> in <sr_server_key_exchange_ecdhe>: audit_ok("mfl", <m>)
where forall <m> in <sr_server_key_exchange_split>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_request_12>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_status>: audit_ok("mfl", <m>)
where forall <m> in <sr_certificate_status_split>: audit_ok("mfl", <m>)
where forall <m> in <sr_new_session_ticket_12>: audit_ok("nst12", <m>)
# RFC 5746 3.7 / RFC 9846 4.2.2 (C5, C25, C280, C285, C286, C291, C292): the renegotiation ServerHello (<sr_enc_sh12r>, the live nonterminal of that message) carries renegotiation_info = client_vd || server_vd (none in a legacy renegotiation) and is no TLS 1.3 ServerHello
where forall <m> in <sr_enc_sh12r>: audit_ok("reneg13", <m>)
where forall <m> in <sr_change_cipher_spec>: audit_ok("nst12", <m>)
where forall <m> in <sr_certificate_12>: audit_ok("cert12", <m>)
where forall <m> in <sr_certificate_12_split>: audit_ok("cert12", <m>)
where forall <m> in <sr_certificate_status>: audit_ok("cs12", <m>)
where forall <m> in <sr_certificate_status_split>: audit_ok("cs12", <m>)
where forall <m> in <sr_server_key_exchange_ecdhe>: audit_ok("ske12", <m>)
where forall <m> in <sr_server_key_exchange_split>: audit_ok("ske12", <m>)
where forall <m> in <sr_server_key_exchange_dhe>: audit_ok("ske12", <m>)
where forall <m> in <sr_server_key_exchange_psk>: audit_ok("ske12", <m>)
where forall <m> in <sr_server_key_exchange_ecdhe_psk>: audit_ok("ske12", <m>)
where forall <m> in <sr_server_hello_12_psk>: audit_ok("sh12", <m>)
where forall <m> in <sr_server_hello_12_ecdhe_psk>: audit_ok("sh12", <m>)
where forall <m> in <sr_certificate_request_12>: audit_ok("cr12", <m>)
where forall <m> in <sr_enc_finished_12>: audit_ok("fin12", <m>)
where forall <m> in <sr_enc_sh12r>: audit_ok("sh12", <m>)
where forall <m> in <sr_enc_cert12r>: audit_ok("cert12", <m>)
where forall <m> in <sr_enc_ske12r>: audit_ok("ske12", <m>)
where forall <m> in <sr_enc_cr12r>: audit_ok("cr12", <m>)
where forall <h> in <rec_hdr_enc12_ccs>: rec_len_bounded_12(<h>)
where forall <m> in <rep_renegotiation_bad_12>: audit_ok("reneg_bad", <m>)
where forall <m> in <app_timer_expired>: audit_ok("reneg_silence", <m>)
where forall <m> in <sr_enc_app_data_12>: audit_ok("mfl_overflow", <m>)
# RFC 7919 / RFC 9846 4.2.7: no group twice in supported_groups
where forall <l> in <named_group_list>: groups_unique(<l>)

# RFC 9846 5.1: the length of a received plaintext record is at most 2^14 (C144)
where forall <h> in <rec_hdr_hs>: rec_len_bounded(<h>)
where forall <h> in <rec_hdr_alert>: rec_len_bounded(<h>)
where forall <h> in <rec_hdr_ccs>: rec_len_bounded(<h>)
# RFC 5246 6.2.3 (C193, C194): the length of a received TLS 1.2 protected record is at most 2^14 + 2048; RFC 9846 5.2 (C147): TLS 1.3 at most 2^14 + 256
# RFC 5246 6.2.2 (C193): the decrypted fragment (TLSCompressed.length) of a protected record is at most 2^14 + 1024 (T13.record12 reports a longer one under the tag len12)
where forall <m> in <sr_enc_sh12r>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_cert12r>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_ske12r>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_cr12r>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_shd12r>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_finished_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_hello_request_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_alert_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_alert_warn_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_alert_end_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_alert_bad_record_mac_12>: audit_ok("len12", <m>)
where forall <m> in <sr_enc_app_data_12>: audit_ok("len12", <m>)
where forall <h> in <rec_hdr_enc12_hs>: rec_len_bounded_12(<h>)
where forall <h> in <rec_hdr_enc12_alert>: rec_len_bounded_12(<h>)
where forall <h> in <rec_hdr_enc12_app>: rec_len_bounded_12(<h>)
where forall <h> in <rec_hdr_enc>: rec_len_bounded_13(<h>)

# the parts of a split message add up to exactly the message (the parts are checked once, from the last part)
where forall <s> in <sr_certificate_12_split>: split_ok(<s>)
where forall <s> in <sr_server_key_exchange_split>: split_ok(<s>)
where forall <s> in <sr_certificate_status_split>: split_ok(<s>)

# RFC 9846 4.2.8, 4.2.7 (F36): no group twice in the client_shares and every share group listed in supported_groups: structural in <ch_extensions_13> (one alternative per share set), no `where` on the sent message but the lists' uniqueness
where forall <l> in <named_group_list_x25519>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1>: groups_unique(<l>)
where forall <l> in <named_group_list_x448>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_secp256r1>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_secp384r1>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_secp521r1>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_x448>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_x25519_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_secp384r1>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_secp521r1>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_x448>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_secp256r1_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_secp521r1>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_x448>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_secp384r1_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_x448>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_secp521r1_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_x448_ffdhe2048>: groups_unique(<l>)
where forall <l> in <named_group_list_x448_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_x448_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_x448_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_x448_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe2048_ffdhe3072>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe2048_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe2048_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe2048_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe3072_ffdhe4096>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe3072_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe3072_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe4096_ffdhe6144>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe4096_ffdhe8192>: groups_unique(<l>)
where forall <l> in <named_group_list_ffdhe6144_ffdhe8192>: groups_unique(<l>)

# Timers (Fandango's only clock): the spec defines no answer to application data, and the KeyUpdate answer may wait for the server's
# next application data (RFC 9846 4.6.3), so Fandango stops waiting after 1 s.
<app_timer_start> ::= <timer_start>
<app_timer_cancel> ::= <timer_cancel>
<app_timer_expired> ::= <timer_expired>
<ku_timer_start> ::= <timer_start>
<ku_timer_cancel> ::= <timer_cancel>
<ku_timer_expired> ::= <timer_expired>
where forall <m> in <app_timer_start>: str(<m>) == "start: 1 (1)\n"
where forall <m> in <app_timer_cancel>: str(<m>) == "cancel: 1\n"
where forall <m> in <app_timer_expired>: str(<m>) == "expired: 1\n"
where forall <m> in <ku_timer_start>: str(<m>) == "start: 2 (1)\n"
where forall <m> in <ku_timer_cancel>: str(<m>) == "cancel: 2\n"
where forall <m> in <ku_timer_expired>: str(<m>) == "expired: 2\n"
