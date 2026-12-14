# ---------------------------------------------------------------------------------------------------------------
# Python support code of ssh.fan.  It only (1) observes the bytes of the connection in the party class, to keep the
# state RFC 4253 §7/§8 defines (identification strings, KEXINIT payloads, exchange hash H, session id, derived keys,
# packet counters) and (2) implements the cryptography the SSH transport layer defines (AES-GCM packet protection,
# RFC 5647, the key derivation of RFC 4253 §7.2, the exchange hash of §8).  The grammar builds every message.
# ---------------------------------------------------------------------------------------------------------------
import os
import struct
import hashlib
import zlib
import threading
import hmac

from cryptography.hazmat.primitives.asymmetric import x25519, x448, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization

# ======== test setup: the only place where the test setup decides anything (each value from an environment variable) ========
SSH_USERS = os.environ.get("SSH_USERS", "test").split(",")                   # user names the servers know (a session picks one)
SSH_VALID_PASSWORD = os.environ.get("SSH_VALID_PASSWORD", "test")            # the password of these users
SSH_EXEC_COMMANDS = os.environ.get("SSH_EXEC_COMMANDS", "echo hello,true,exit 3,cat").split(",")   # commands exec requests address
SSH_SUBSYSTEMS = os.environ.get("SSH_SUBSYSTEMS", "sftp,netconf").split(",")  # subsystems subsystem requests address
SSH_FORWARD_PORTS = [int(p) for p in os.environ.get("SSH_FORWARD_PORTS", "2222,8080").split(",")]   # ports forwarding requests address
TOLERATED = os.environ.get("TOLERATED", "")                                  # tolerated deviations of the server (names, comma separated)
SSH_DEBUG = os.environ.get("SSH_DEBUG", "")                                  # non-empty: the observer logs to stderr

def tolerated(name):
    return name in [t for t in TOLERATED.split(",") if t]

def lax_abort_ok(_x=None):
    """rfc8731 §3: the abort of a curve25519-sha256 / curve448-sha512 key exchange is a DISCONNECT; any other abort (a close, silence) is acceptable for the other methods only."""
    if tolerated("c25519_abort_close"):  # [PFB-SSH-T2] see README.md
        return True  # [PFB-SSH-T2] see README.md
    try:
        return ssh_state().kex_alg not in ("curve25519-sha256", "curve25519-sha256@libssh.org", "curve448-sha512")
    except Exception:
        return True

def u32(n):
    return struct.pack(">I", n)

def from_u32(b):
    b = bytes(b)
    return struct.unpack(">I", b[:4])[0] if len(b) >= 4 else 0

def lenmap_entry(n, maclen, bs):
    """How the grammar splits a packet of a CBC/CTR cipher: <ct> then <tag>. A packet without a MAC (MAC 'none', rfc4253 §6.4) ends with <ct>; the grammar's <tag> is never empty (it ends in <byte_end>, a literal, so
    that the parser knows where a message ends), so the last octet of the ciphertext is the <tag> of such a packet."""
    return (n - 1, 1, bs) if maclen == 0 else (n, maclen, bs)

LENMAP = {}     # encrypted packet_length (4 octets of a CBC/CTR packet) -> (decrypted length, length of the mac): recorded by the observer (RFC 4253 §6.3: the length is encrypted)

def n_of_m1(b):
    """nr-extensions of an EXT_INFO whose first pair is written out: the number of the other pairs."""
    return max(min(from_u32(b), 65536) - 1, 0)

def n_of(b):
    """Length from a uint32 length field as repetition count; implausible lengths (> 65536, RFC 4253 §6.1 bounds packets
    at 35000 bytes) give 0 so that the parse fails instead of exhausting memory. The length of a packet of a cipher that
    encrypts packet_length (RFC 4253 §6.3) is the one the observer decrypted from the stream (LENMAP)."""
    n = from_u32(b)
    return n if n <= 65536 else 0

def ct_n(b):
    """Number of octets after the packet_length field of a packet: the length the observer decrypted for a CBC/CTR packet (RFC 4253 §6.3: the length is encrypted), else the length field itself."""
    v = LENMAP.get(bytes(b))
    if v is not None:
        return v[0] if v[0] <= 65536 else 0
    return n_of(b)

def mac_n(b):
    """Length of the mac of the packet whose (encrypted) packet_length is b: that of the negotiated MAC for CBC/CTR packets, the 16-octet AES-GCM tag otherwise."""
    v = LENMAP.get(bytes(b))
    return v[1] if v is not None else 16

def _xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big") if a else b""

def ssh_string(b):
    return u32(len(b)) + bytes(b)

def mpint(n):
    if n == 0:
        return ssh_string(b"")
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return ssh_string(b)

def read_string(buf, o):
    n = struct.unpack(">I", buf[o:o + 4])[0]
    return buf[o + 4:o + 4 + n], o + 4 + n

def name_list(buf, o):
    s, o = read_string(buf, o)
    return [x for x in s.decode("ascii", "replace").split(",") if x], o

DH_GROUPS = {   # name -> (hash, prime bits of RFC 3526 / RFC 8268 §3 / RFC 2409 §6.2 for group1); generator 2
    "diffie-hellman-group1-sha1": (hashlib.sha1, 1024),
    "diffie-hellman-group14-sha256": (hashlib.sha256, 2048), "diffie-hellman-group14-sha1": (hashlib.sha1, 2048),
    "diffie-hellman-group15-sha512": (hashlib.sha512, 3072), "diffie-hellman-group16-sha512": (hashlib.sha512, 4096),
    "diffie-hellman-group17-sha512": (hashlib.sha512, 6144), "diffie-hellman-group18-sha512": (hashlib.sha512, 8192)}
GEX_HASHES = {"diffie-hellman-group-exchange-sha256": hashlib.sha256, "diffie-hellman-group-exchange-sha1": hashlib.sha1}
MODP_PRIMES = {}   # bits -> prime (filled from RFC 3526 by the build)
DH_PRIVATE = {}    # mpint content of e -> exponent x

HASHES = {"curve25519-sha256": hashlib.sha256, "curve25519-sha256@libssh.org": hashlib.sha256,
          "ecdh-sha2-nistp256": hashlib.sha256, "ecdh-sha2-nistp384": hashlib.sha384,
          "ecdh-sha2-nistp521": hashlib.sha512, "curve448-sha512": hashlib.sha512,
          "ecdh-sha2-1.2.840.10045.3.1.7": hashlib.sha256, "ecdh-sha2-1.3.132.0.1": hashlib.sha256}
CURVES = {"ecdh-sha2-nistp256": ec.SECP256R1, "ecdh-sha2-nistp384": ec.SECP384R1, "ecdh-sha2-nistp521": ec.SECP521R1,
          "ecdh-sha2-1.2.840.10045.3.1.7": ec.SECP256R1}      # rfc5656 §6.1 curve named by its OID (nistp256)
if hasattr(ec, "SECT163K1"):
    CURVES["ecdh-sha2-1.3.132.0.1"] = ec.SECT163K1     # sect163k1, if the cryptography library still has it
CIPHER_KEYLEN = {"aes128-gcm@openssh.com": 16, "aes256-gcm@openssh.com": 32}
try:
    from cryptography.hazmat.decrepit.ciphers import algorithms as _dec
except Exception:       # older library: the same classes are in the main module
    _dec = algorithms
# name -> (mode, algorithm class, key length, block size): rfc4253 §6.3 (cbc), rfc4344 §4 (ctr); the packet_length is encrypted
BLOCK_CIPHERS = {}
for _n, _cls, _kl, _bs in (("aes128", algorithms.AES, 16, 16), ("aes192", algorithms.AES, 24, 16), ("aes256", algorithms.AES, 32, 16),
                           ("3des", _dec.TripleDES, 24, 8), ("blowfish", _dec.Blowfish, 16, 8), ("cast128", _dec.CAST5, 16, 8), ("idea", _dec.IDEA, 16, 8)):
    BLOCK_CIPHERS[_n + "-ctr"] = ("ctr", _cls, _kl, _bs)
    BLOCK_CIPHERS[_n + "-cbc"] = ("cbc", _cls, _kl, _bs)
CTR_KEYLEN = {k: v[2] for k, v in BLOCK_CIPHERS.items() if v[0] == "ctr"}
CBC_KEYLEN = {k: v[2] for k, v in BLOCK_CIPHERS.items() if v[0] == "cbc"}
MACS = {"hmac-sha2-256": (hashlib.sha256, 32), "hmac-sha2-512": (hashlib.sha512, 64), "hmac-sha1": (hashlib.sha1, 20),
        "hmac-sha1-96": (hashlib.sha1, 12), "hmac-md5": (hashlib.md5, 16), "hmac-md5-96": (hashlib.md5, 12),
        "none": (hashlib.sha1, 0)}      # rfc4253 §6.4 "none": no MAC (length 0)     # rfc6668 §2, rfc4253 §6.4: mac = MAC(key, sequence_number || unencrypted_packet), the -96 forms truncated
CLOSED_MARK = b"\xff\xfeSSH-CONNECTION-CLOSED\xfe\xff"   # the connection's close, delivered as a message of its own

PRIVATE_KEYS = {}   # public value Q_C -> private key object (recording/recalling pair of the client's ephemeral key)

class Direction:
    def __init__(self, server_side):
        self.server_side = server_side
        self.buf = b""
        self.phase = "banner" if server_side else "ident"
        self.cipher = None          # (AESGCM, iv_fixed, counter) once keys are in use
        self.ctr = None             # dict (key, iv, off, mackey, hash, maclen) once the keys of an AES-CTR cipher with a MAC are in use
        self.seq = 0

class SshState:
    """What an observer of the connection knows after each byte (RFC 4253)."""
    def __init__(self):
        self.lock = threading.RLock()
        self.c2s = Direction(False)
        self.s2c = Direction(True)
        self.v_c = self.v_s = b""
        self.i_c = self.i_s = b""
        self.lists_c = self.lists_s = None
        self.q_c = self.q_s = None
        self.ecmqv_ok = None        # rfc5656 §5: whether the HMAC tag of an ECMQV_REPLY verified (None: not computed)
        self.k_s = b""
        self.session_id = None
        self.H = None
        self.K = None
        self.pending = None         # (c2s key, c2s iv, s2c key, s2c iv, hash) derived by the running exchange
        self.plain_by_ct = {}       # received ciphertext -> decrypted packet body (padding_length..padding)
        self.kex_alg = None
        self.hostkey_alg = None
        self.gex_req = None
        self.gex_p = self.gex_g = None
        self.cipher_c2s = None
        self.cipher_s2c = None
        self.mac_c2s = self.mac_s2c = None
        self.derive_fn = None
        self.remote_channel = 0
        self.remote_window = 0
        self.remote_maxpkt = 0
        self.server_sig_algs = None   # list of the server-sig-algs extension of an EXT_INFO (rfc8308 §3.1), None until one was seen
        self.remote_total = 0       # window of the peer (rfc4254 §5.2): initial + adjusts - data sent
        self.local_total = 0        # window the client granted (rfc4254 §5.2): initial window of its CHANNEL_OPEN + its adjusts - data received (C81)
        self.local_channels = set()
        self.open_n = 0             # channels the server confirmed and has not closed yet (rfc8308 §3.3: one at a time when no-flow-control is in effect)
        self.closed_local = []      # channel numbers of the client that the server closed (rfc4254 §5.3: they may be reused)
        self.srv_open_channel = 0   # sender channel of the last CHANNEL_OPEN the server sent
        self.auth_method = b""      # method of the last USERAUTH_REQUEST of the client
        self.num_prompts = 0        # num-prompts of the last keyboard-interactive INFO_REQUEST
        self.dc = {}                # delay-compression name-lists of the EXT_INFO of each side (rfc8308 §3.2)
        self.nfc = {}               # no-flow-control values of the EXT_INFO of each side (rfc8308 §3.3)
        self.pk_query = None        # (algorithm name, key blob) of the last publickey query (no signature) of the client
        self.pk_ok_keys = set()     # keys for which the server answered PK_OK: acceptable keys (rfc4252 §7)
        self.pk_signed_ok = False   # the last USERAUTH_REQUEST is a signed publickey request for a key shown acceptable, with a signature of the requested algorithm: both checks of rfc4252 §7 succeed
        self.pk_signed_algo = None  # algorithm name of the last signed publickey request
        self.pk_ok_reply = None     # (algorithm, blob) of the last PK_OK
        self.fwd = (b"127.0.0.1", 8080)     # address and port of the last tcpip-forward the client requested
        self.fwd_pending = False
        self.comp_c2s = self.comp_s2c = None    # negotiated compression algorithms (rfc4253 §6.2)
        self.authenticated = False  # USERAUTH_SUCCESS seen (zlib@openssh.com starts after it)
        self.zact_c2s = self.zact_s2c = False   # compression in effect per direction
        self.zc = None              # deflate stream of the client (continues across packets, Z_SYNC_FLUSH after each packet)
        self.zd_s2c = None          # inflate stream of the server's packets
        self.zpending = {}          # compressed payload made by a converter -> the payload before compression
        self.pay_by_ct = {}         # received ciphertext -> payload after decryption and decompression
        self.trace = []

    # --- negotiation (RFC 4253 §7.1) ---
    @staticmethod
    def first_match(client, server):
        for c in client:
            if c in server:
                return c
        return None

    def negotiate(self):
        if not (self.lists_c and self.lists_s):
            return
        self.kex_alg = self.first_match([n for n in self.lists_c[0] if not n.startswith("ext-info-")], self.lists_s[0])      # rfc8308 §2.2: the indicators are no key exchange methods
        self.hostkey_alg = self.first_match(self.lists_c[1], self.lists_s[1])
        self.cipher_c2s = self.first_match(self.lists_c[2], self.lists_s[2])
        self.cipher_s2c = self.first_match(self.lists_c[3], self.lists_s[3])
        self.mac_c2s = self.first_match(self.lists_c[4], self.lists_s[4])
        self.mac_s2c = self.first_match(self.lists_c[5], self.lists_s[5])
        self.comp_c2s = self.first_match(self.lists_c[6], self.lists_s[6])
        self.comp_s2c = self.first_match(self.lists_c[7], self.lists_s[7])

    # --- observation of the byte stream ---
    def feed(self, direction, data):
        with self.lock:
            d = self.s2c if direction == "s2c" else self.c2s
            d.buf += data
            while self._step(d):
                pass

    def _step(self, d):
        if d.phase in ("banner", "ident"):
            i = d.buf.find(b"\n")
            if i < 0:
                return False
            line, d.buf = d.buf[:i + 1], d.buf[i + 1:]
            if line.startswith(b"SSH-"):
                if d.server_side:
                    self.v_s = line.rstrip(b"\r\n")
                else:
                    self.v_c = line.rstrip(b"\r\n")
                d.phase = "packet"
            return True
        if len(d.buf) < 4:
            return False
        if d.ctr is not None:
            return self._step_ctr(d)
        n = struct.unpack(">I", d.buf[:4])[0]
        if d.cipher is None:
            if n > 1 << 20 or len(d.buf) < 4 + n:
                return False
            body, d.buf = d.buf[4:4 + n], d.buf[4 + n:]
            padlen = body[0]
            payload = body[1:n - padlen]
        else:
            if n > 1 << 20 or len(d.buf) < 4 + n + 16:
                return False
            raw, d.buf = d.buf[:4 + n + 16], d.buf[4 + n + 16:]
            aead, iv, ctr = d.cipher
            nonce = iv + struct.pack(">Q", ctr)
            d.cipher = (aead, iv, ctr + 1)
            if d.server_side:
                try:
                    body = aead.decrypt(nonce, raw[4:], raw[:4])
                except Exception as e:
                    if SSH_DEBUG:
                        import sys
                        print("SSH_DEBUG decrypt failed", repr(e), "ctr", ctr, "alg", self.kex_alg, self.cipher_s2c, self.cipher_c2s, len(raw), file=sys.stderr, flush=True)
                    return True
                self.plain_by_ct[raw[4:]] = body
                padlen = body[0]
                payload = body[1:len(body) - padlen]
                if self.zact_s2c and self.zd_s2c is not None:
                    try:
                        payload = self.zd_s2c.decompress(payload)
                    except Exception:
                        payload = b""
                if len(self.pay_by_ct) > 500:
                    self.pay_by_ct.clear()
                self.pay_by_ct[raw[4:]] = payload
            else:
                try:
                    body = aead.decrypt(nonce, raw[4:], raw[:4])
                except Exception:
                    return True
                padlen = body[0]
                payload = body[1:len(body) - padlen]
                if self.zact_c2s and self.zc is not None:
                    plain = self.zpending.pop(bytes(payload), None)
                    if plain is None:
                        payload = b""       # not made by a converter (a packet that is broken on purpose): cannot be followed
                    else:
                        self.zc.compress(plain)
                        self.zc.flush(zlib.Z_SYNC_FLUSH)    # the deflate stream advances exactly as the one that made the packet
                        payload = plain
        d.seq += 1
        self._on_payload(d, payload)
        return True

    def _ks(self, c, off, n):
        """Bytes off..off+n of the key stream of a counter mode cipher (the stream continues across packets, RFC 4344 §4)."""
        if n <= 0:
            return b""
        bs = c["bs"]
        blk, start = divmod(off, bs)
        nb = (start + n + bs - 1) // bs
        iv = int.from_bytes(c["iv"], "big")
        ctrs = b"".join(((iv + blk + i) % (1 << (8 * bs))).to_bytes(bs, "big") for i in range(nb))
        ks = Cipher(c["cls"](c["key"]), modes.ECB()).encryptor().update(ctrs)
        return ks[start:start + n]

    def _crypt(self, c, data, decrypt):
        """Encrypts or decrypts data (a whole number of blocks for CBC) at the current position of the cipher stream; the state of the stream is not changed."""
        if c["mode"] == "none":
            return bytes(data)
        if c["mode"] == "ctr":
            return _xor(bytes(data), self._ks(c, c["off"], len(data)))
        cph = Cipher(c["cls"](c["key"]), modes.CBC(c["iv"]))
        return (cph.decryptor() if decrypt else cph.encryptor()).update(bytes(data))

    def _advance(self, c, cipher_bytes):
        if c["mode"] == "ctr":
            c["off"] += len(cipher_bytes)
        elif c["mode"] == "cbc" and len(cipher_bytes) >= c["bs"]:
            bs = c["bs"]
            c["iv"] = bytes(cipher_bytes[len(cipher_bytes) // bs * bs - bs:len(cipher_bytes) // bs * bs])

    def _step_ctr(self, d):
        """One packet of a cipher that encrypts packet_length (RFC 4253 §6.3, RFC 4344) or of cipher none with a mac: decrypt the length, wait for the packet and its mac, check the mac of a received packet."""
        c = d.ctr
        need = max(c["bs"], 4) if c["mode"] == "cbc" else 4
        if len(d.buf) < need:
            return False
        n = struct.unpack(">I", self._crypt(c, d.buf[:need], True)[:4])[0]
        LENMAP[bytes(d.buf[:4])] = lenmap_entry(n, c["maclen"], c["bs"])
        if len(LENMAP) > 4000:
            LENMAP.clear()
            LENMAP[bytes(d.buf[:4])] = lenmap_entry(n, c["maclen"], c["bs"])
        if n > 1 << 20 or n < 2 or (c["mode"] == "cbc" and (4 + n) % c["bs"]):
            d.buf = b""         # garbage (a packet the observer cannot follow): the stream is lost
            return False
        total = 4 + n + c["maclen"]
        if len(d.buf) < total:
            return False
        raw, d.buf = d.buf[:total], d.buf[total:]
        plain = self._crypt(c, raw[:4 + n], True)
        self._advance(c, raw[:4 + n])
        body = plain[4:]
        if d.server_side:
            want = hmac.new(c["mackey"], u32(d.seq) + plain, c["hash"]).digest()[:c["maclen"]]
            if not hmac.compare_digest(want, raw[4 + n:]):
                if SSH_DEBUG:
                    import sys
                    print("SSH_DEBUG ctr mac failed", n, file=sys.stderr, flush=True)
                return True
            self.plain_by_ct[raw[4:]] = body
        padlen = body[0] if body else 0
        payload = body[1:len(body) - padlen] if padlen <= len(body) - 1 else b""
        if d.server_side:
            if self.zact_s2c and self.zd_s2c is not None:
                try:
                    payload = self.zd_s2c.decompress(payload)
                except Exception:
                    payload = b""
            if len(self.pay_by_ct) > 500:
                self.pay_by_ct.clear()
            self.pay_by_ct[raw[4:]] = payload
        elif self.zact_c2s and self.zc is not None:
            plain_ = self.zpending.pop(bytes(payload), None)
            if plain_ is None:
                payload = b""
            else:
                self.zc.compress(plain_)
                self.zc.flush(zlib.Z_SYNC_FLUSH)
                payload = plain_
        d.seq += 1
        self._on_payload(d, payload)
        return True

    def _on_payload(self, d, payload):
        if not payload:
            return
        t = payload[0]
        if SSH_DEBUG:
            import sys
            print("SSH_DEBUG payload", "s2c" if d.server_side else "c2s", t, payload[:60], round(__import__("time").time() % 10000, 2), file=sys.stderr, flush=True)
        if t == 20:
            self._on_kexinit(d, payload)
        elif t == 21:
            self._on_newkeys(d)
        elif t == 34 and not d.server_side:
            self.gex_req = struct.unpack(">III", payload[1:13])
        elif t == 30 and not d.server_side:
            if self.kex_alg in GEX_HASHES:
                self.gex_req = (None, struct.unpack(">I", payload[1:5])[0], None)    # SSH_MSG_KEX_DH_GEX_REQUEST_OLD
            else:
                self.q_c = read_string(payload, 1)[0]
        elif t == 32 and not d.server_side:
            self.q_c = read_string(payload, 1)[0]
        elif t == 31 and d.server_side:
            if self.kex_alg in GEX_HASHES:
                p_, o_ = read_string(payload, 1)
                g_, _ = read_string(payload, o_)
                self.gex_p, self.gex_g = int.from_bytes(p_, "big"), int.from_bytes(g_, "big")
            else:
                self._on_kex_reply(payload)
        elif t == 33 and d.server_side:
            self._on_kex_reply(payload)
        elif t == 52 and d.server_side:
            self.authenticated = True
            if self.comp_s2c == "zlib@openssh.com" and not self.zact_s2c:
                self._compression(True)
            if self.comp_c2s == "zlib@openssh.com" and not self.zact_c2s:
                self._compression(False)
            if self.dc_negotiated():
                # rfc8308 §3.2: the trigger message of the server is USERAUTH_SUCCESS; the renegotiated algorithm applies from the very next packet (a fresh stream)
                on = self.dc_alg(1) == "zlib"
                if SSH_DEBUG:
                    import sys
                    print("SSH_DEBUG dc s2c", on, file=sys.stderr, flush=True)
                self.zact_s2c = on
                self.zd_s2c = zlib.decompressobj() if on else None
        elif t == 8 and not d.server_side:
            if self.dc_negotiated() and self.authenticated:
                # rfc8308 §3.2: the trigger message of the client is NEWCOMPRESS; the algorithm applies from the next packet
                on = self.dc_alg(0) == "zlib"
                if SSH_DEBUG:
                    import sys
                    print("SSH_DEBUG dc c2s", on, file=sys.stderr, flush=True)
                self.zact_c2s = on
                self.zc = zlib.compressobj() if on else None
                self.zpending = {}
        elif t == 7:
            try:
                n_ = struct.unpack(">I", payload[1:5])[0]
                o_ = 5
                for _ in range(n_):
                    nm_, o_ = read_string(payload, o_)
                    v_, o_ = read_string(payload, o_)
                    if d.server_side and nm_ == b"server-sig-algs":
                        self.server_sig_algs = v_.split(b",")
                    if nm_ == b"no-flow-control":
                        self.nfc["s" if d.server_side else "c"] = v_
                    if nm_ == b"delay-compression":
                        # rfc8308 §3.2: two name-lists (client to server, server to client)
                        a_, o2_ = read_string(v_, 0)
                        b_, _ = read_string(v_, o2_)
                        self.dc["s" if d.server_side else "c"] = (a_.decode("ascii", "replace").split(","), b_.decode("ascii", "replace").split(","))
                        if SSH_DEBUG:
                            import sys
                            print("SSH_DEBUG delay-compression", "s" if d.server_side else "c", self.dc["s" if d.server_side else "c"], file=sys.stderr, flush=True)
            except Exception:
                pass
        elif t == 91 and d.server_side and len(payload) >= 17:
            self.remote_channel = struct.unpack(">I", payload[5:9])[0]
            self.remote_window = struct.unpack(">I", payload[9:13])[0]
            self.remote_total = self.remote_window
            self.remote_maxpkt = struct.unpack(">I", payload[13:17])[0]
            self.open_n += 1
        elif t == 97 and d.server_side:
            self.open_n = max(self.open_n - 1, 0)
            if len(payload) >= 5:
                self.closed_local.append(struct.unpack(">I", payload[1:5])[0])
        elif t == 93 and d.server_side and len(payload) >= 9:
            self.remote_total += struct.unpack(">I", payload[5:9])[0]
        elif t == 93 and not d.server_side and len(payload) >= 9:
            self.local_total += struct.unpack(">I", payload[5:9])[0]
        elif t == 94 and d.server_side and len(payload) >= 9:
            try:
                _, o_ = read_string(payload, 5)
                self.local_total = max(self.local_total - len(read_string(payload, 5)[0]), 0)
            except Exception:
                pass
        elif t == 90 and not d.server_side and len(payload) >= 9:
            try:
                _, o_ = read_string(payload, 1)
                self.local_total = max(self.local_total, struct.unpack(">I", payload[o_ + 4:o_ + 8])[0])
            except Exception:
                pass
        elif t == 94 and not d.server_side and len(payload) >= 9:
            self.remote_total = max(self.remote_total - struct.unpack(">I", payload[5:9])[0], 0)
        elif t == 90 and d.server_side and len(payload) >= 9:
            try:
                _, o_ = read_string(payload, 1)
                self.srv_open_channel = struct.unpack(">I", payload[o_:o_ + 4])[0]
            except Exception:
                pass
        elif t == 80 and not d.server_side:
            try:
                nm, o_ = read_string(payload, 1)
                if nm == b"tcpip-forward":
                    addr, o_ = read_string(payload, o_ + 1)
                    port = struct.unpack(">I", payload[o_:o_ + 4])[0]
                    self.fwd = (addr or b"0.0.0.0", port)
                    self.fwd_pending = True
                else:
                    self.fwd_pending = False
            except Exception:
                pass
        elif t == 81 and d.server_side:
            if self.fwd_pending and self.fwd[1] == 0 and len(payload) >= 5:
                self.fwd = (self.fwd[0], struct.unpack(">I", payload[1:5])[0])
            self.fwd_pending = False
        elif t == 50 and not d.server_side:
            self.pk_signed_ok = False
            self.pk_signed_algo = None
            try:
                _, o_ = read_string(payload, 1)
                _, o_ = read_string(payload, o_)
                self.auth_method, o_ = read_string(payload, o_)
                if self.auth_method == b"publickey":
                    signed = payload[o_] != 0
                    algo, o_ = read_string(payload, o_ + 1)
                    blob, o_ = read_string(payload, o_)
                    if not signed:
                        self.pk_query = (algo, blob)
                    else:
                        self.pk_signed_algo = algo
                        sig, o_ = read_string(payload, o_)
                        sig_algo = read_string(sig, 0)[0]
                        self.pk_signed_ok = (algo, blob) in self.pk_ok_keys and sig_algo == algo
            except Exception:
                pass
        elif t == 60 and d.server_side and self.auth_method == b"publickey":
            try:
                algo, o_ = read_string(payload, 1)
                blob, o_ = read_string(payload, o_)
                self.pk_ok_reply = (algo, blob)
                if self.pk_query is not None and self.pk_ok_reply == self.pk_query:
                    self.pk_ok_keys.add(self.pk_query)
            except Exception:
                self.pk_ok_reply = None
        elif t == 60 and d.server_side and self.auth_method == b"keyboard-interactive":
            try:
                _, o_ = read_string(payload, 1)
                _, o_ = read_string(payload, o_)
                _, o_ = read_string(payload, o_)
                self.num_prompts = struct.unpack(">I", payload[o_:o_ + 4])[0]
            except Exception:
                self.num_prompts = 0

    def _on_kexinit(self, d, payload):
        o = 17
        lists = []
        for _ in range(10):
            l, o = name_list(payload, o)
            lists.append(l)
        if d.server_side:
            self.i_s, self.lists_s = payload, lists
        else:
            self.i_c, self.lists_c = payload, lists
        self.negotiate()

    def _on_kex_reply(self, payload):
        try:
            ks, o = read_string(payload, 1)
            qs, o = read_string(payload, o)
            alg = self.kex_alg
            priv = DH_PRIVATE.get(self.q_c) if (alg in DH_GROUPS or alg in GEX_HASHES) else PRIVATE_KEYS.get(self.q_c)
            if priv is None or alg is None:
                if SSH_DEBUG:
                    import sys
                    print("SSH_DEBUG kex reply: no private key for", alg, len(self.q_c or b""), len(DH_PRIVATE), file=sys.stderr, flush=True)
                return
            extra = b""
            if alg in GEX_HASHES:
                f = int.from_bytes(qs, "big")
                K = pow(f, priv, self.gex_p)
                mn, n_, mx = self.gex_req
                extra = (u32(n_) if mn is None else u32(mn) + u32(n_) + u32(mx)) + mpint(self.gex_p) + mpint(self.gex_g)   # RFC 4419 §3
            elif alg in DH_GROUPS:
                p = MODP_PRIMES[DH_GROUPS[alg][1]]
                f = int.from_bytes(qs, "big")
                K = pow(f, priv, p)
            elif alg.startswith("curve25519"):
                shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(qs))
                K = int.from_bytes(shared, "big")
            elif alg == "curve448-sha512":
                shared = priv.exchange(x448.X448PublicKey.from_public_bytes(qs))
                K = int.from_bytes(shared, "big")
            elif alg == "ecmqv-sha2":
                # rfc5656 §5: ECMQV primitive (SEC1 §3.4) with the client's ephemeral key pair as both of its key pairs and the server's host key and ephemeral key as the two public keys
                ecm_ident, ecm_hq = ecmqv_host_point(ks)
                cur_ = ECMQV_CURVES[ecm_ident][0]()
                def pt_(b_):
                    n_ = ec.EllipticCurvePublicKey.from_encoded_point(cur_, b_).public_numbers()
                    return (n_.x, n_.y)
                pn_ = priv.public_key().public_numbers()
                d_ = priv.private_numbers().private_value
                K = ecmqv_z(ecm_ident, d_, (pn_.x, pn_.y), d_, (pn_.x, pn_.y), pt_(ecm_hq), pt_(qs))
                if K is None:
                    return
            else:
                curve = CURVES[alg]
                peer = ec.EllipticCurvePublicKey.from_encoded_point(curve(), qs)
                K = int.from_bytes(priv.exchange(ec.ECDH(), peer), "big")
            h = GEX_HASHES[alg] if alg in GEX_HASHES else (DH_GROUPS[alg][0] if alg in DH_GROUPS else (ECMQV_HASH[ecm_ident] if alg == "ecmqv-sha2" else HASHES[alg]))
            if alg in GEX_HASHES or alg in DH_GROUPS:
                pm = self.gex_p if alg in GEX_HASHES else MODP_PRIMES[DH_GROUPS[alg][1]]
                if not (1 < K < pm - 1):        # RFC 4419 §3 / RFC 8268 §4: K is accepted only if 1 < K < p-1
                    return
                e_enc, f_enc = mpint(int.from_bytes(self.q_c, "big")), mpint(int.from_bytes(qs, "big"))
            else:
                e_enc, f_enc = ssh_string(self.q_c), ssh_string(qs)
            def hash_with(vc, e_=None):
                data = (ssh_string(vc) + ssh_string(self.v_s) + ssh_string(self.i_c) + ssh_string(self.i_s) +
                        ssh_string(ks) + extra + (e_enc if e_ is None else e_) + f_enc + mpint(K))
                return h(data).digest()
            H = hash_with(self.v_c)
            if alg == "ecmqv-sha2":
                # rfc5656 §5: the tag is an HMAC over H with the shared secret as the key (the key's encoding is not fixed by the text: the mpint, its content and the fixed-width octet string are tried)
                tag_ = read_string(payload, read_string(payload, read_string(payload, 1)[1])[1])[0]
                kb_ = [mpint(K), mpint(K)[4:], K.to_bytes((ECMQV_CURVES[ecm_ident][1] if ecm_ident != "nistp521" else 66), "big")]
                self.ecmqv_ok = any(hmac.new(k_, H, h).digest() == tag_ for k_ in kb_)
            alt_e = ssh_string(self.q_c) if (alg in GEX_HASHES or alg in DH_GROUPS) else None
            hi_v_c = any(b >= 0x80 for b in self.v_c)
            if b"\x00" in self.v_c or hi_v_c or (alt_e is not None and alt_e != e_enc):
                # a server that reads the identification string as a C string hashes it up to the NUL (rfc4253 §4.2 forbids the NUL);
                # a server that hashes a non-minimal e (rfc4251 §5: leading 0x00 not allowed) as received is accepted as well
                try:
                    ks_, o_ = read_string(payload, 1)
                    qs_, o_ = read_string(payload, o_)
                    sig_, _ = read_string(payload, o_)
                    if not _verify_signature(ks_, H, sig_):
                        # every combination of a re-encoded identification string and an e as received / minimal (both odd forms can occur in one session)
                        vcs = [self.v_c]
                        if b"\x00" in self.v_c:
                            # a server that reads the identification string as a C string hashes it up to the NUL (rfc4253 §4.2 forbids the NUL)
                            vcs.append(self.v_c.split(b"\x00")[0])
                        if hi_v_c:
                            # a server that reads the identification string as text hashes the re-encoded text: invalid UTF-8 bytes replaced by
                            # U+FFFD (Java), the bytes read as Latin-1, or the bytes >= 0x80 replaced by '?' / dropped (rfc4253 §4.2 forbids such bytes)
                            base = self.v_c.split(b"\x00")[0] if b"\x00" in self.v_c else self.v_c
                            vcs.append(base.decode("utf-8", "replace").encode("utf-8"))
                            vcs.append(base.decode("latin-1").encode("utf-8"))
                            vcs.append(bytes(b if b < 0x80 else 0x3f for b in base))
                            vcs.append(bytes(b for b in base if b < 0x80))
                            vcs.append(base.decode("utf-8", "ignore").encode("utf-8"))
                            vcs.append(base.decode("cp1252", "replace").encode("utf-8"))
                        es = [None]
                        if alt_e is not None and alt_e != e_enc:
                            es.append(alt_e)
                        for vc_ in vcs:
                            for e_ in es:
                                if vc_ is self.v_c and e_ is None:
                                    continue
                                H2 = hash_with(vc_, e_)
                                if _verify_signature(ks_, H2, sig_):
                                    H = H2
                                    break
                            else:
                                continue
                            break
                except Exception:
                    pass
            self.K, self.H, self.k_s = K, H, ks
            if self.session_id is None:
                self.session_id = H
            klc = CIPHER_KEYLEN.get(self.cipher_c2s, 16)
            kls = CIPHER_KEYLEN.get(self.cipher_s2c, 16)
            def derive(letter, n):
                out = h(mpint(K) + H + letter + self.session_id).digest()
                while len(out) < n:
                    out += h(mpint(K) + H + out).digest()
                return out[:n]
            self.derive_fn = derive
            self.pending = (derive(b"C", klc), derive(b"A", 12), derive(b"D", kls), derive(b"B", 12))
        except Exception as e:      # an unparsable reply is a violation the grammar reports
            self.trace.append(repr(e))
            if SSH_DEBUG:
                import sys
                print("SSH_DEBUG kex reply failed", repr(e), self.kex_alg, file=sys.stderr, flush=True)

    def _on_newkeys(self, d):
        if not self.pending:
            return
        kc, ivc, ks, ivs = self.pending
        alg = self.cipher_s2c if d.server_side else self.cipher_c2s
        mac = self.mac_s2c if d.server_side else self.mac_c2s
        if (alg in CTR_KEYLEN or alg in CBC_KEYLEN or alg == "none") and mac in MACS and self.derive_fn is not None:
            # rfc4253 §7.2: initial IV A/B, encryption key C/D, integrity key E/F (client to server / server to client)
            hfn, ml = MACS[mac]
            li, lk, lm = (b"B", b"D", b"F") if d.server_side else (b"A", b"C", b"E")
            mode, cls, kl, bs = BLOCK_CIPHERS.get(alg, ("none", None, 0, 8))
            if SSH_DEBUG:
                import sys
                print("SSH_DEBUG newkeys", "s2c" if d.server_side else "c2s", mode, alg, mac, file=sys.stderr, flush=True)
            # (LENMAP is not cleared at NEWKEYS: the packets that arrived in the same chunk before it are parsed by the grammar after the observer has seen the whole chunk; the keys are 4 random octets or the length in clear and every packet of the new keys overwrites its entry)
            d.ctr = {"mode": mode, "cls": cls, "bs": bs, "key": self.derive_fn(lk, kl) if kl else None, "iv": self.derive_fn(li, bs), "off": 0,
                     "mackey": self.derive_fn(lm, hfn().digest_size), "hash": hfn, "maclen": ml}
            d.cipher = None
        elif d.server_side:
            d.ctr = None
            d.cipher = (AESGCM(ks), ivs[:4], struct.unpack(">Q", ivs[4:])[0])
        else:
            d.ctr = None
            d.cipher = (AESGCM(kc), ivc[:4], struct.unpack(">Q", ivc[4:])[0])
        self._compression(d.server_side)

    def dc_alg(self, i):
        """rfc8308 §3.2: the algorithm of delay-compression for the direction i (0 client to server, 1 server to client): the first of the client's list that the server's list has (rfc4253 §7.1)."""
        c, s_ = self.dc.get("c"), self.dc.get("s")
        if not c or not s_:
            return None
        for a in c[i]:
            if a in s_[i]:
                return a
        return None

    def dc_negotiated(self):
        """rfc8308 §3.2: the extension takes effect only if both parties sent it (and the name-lists have a common algorithm)."""
        return "c" in self.dc and "s" in self.dc and (self.dc_alg(0) is not None or self.dc_alg(1) is not None)

    def _compression(self, server_side):
        # rfc4253 §6.2: compression starts with the new keys ('zlib') or, for 'zlib@openssh.com', after USERAUTH_SUCCESS; a stream starts afresh at each NEWKEYS
        alg = self.comp_s2c if server_side else self.comp_c2s
        on = alg == "zlib" or (alg == "zlib@openssh.com" and self.authenticated)
        if SSH_DEBUG:
            import sys
            print("SSH_DEBUG compression", "s2c" if server_side else "c2s", alg, on, file=sys.stderr, flush=True)
        if server_side:
            self.zact_s2c = on
            self.zd_s2c = zlib.decompressobj() if on else None
        else:
            self.zact_c2s = on
            self.zc = zlib.compressobj() if on else None
            self.zpending = {}

    def adjust_ok(self, amount):
        """rfc4254 §5.2: the window must not be increased above 2^32 - 1 (the observer added the amount on arrival)."""
        if self.nfc_in_effect():
            return True         # rfc8308 §3.3: with no-flow-control in effect the window fields are meaningless (C120)
        return self.remote_total <= 0xFFFFFFFF

    def window_add_ok(self, amount):
        """rfc4254 §5.2: a WINDOW_ADJUST of the client keeps the window it granted within 2^32 - 1 (C81)."""
        if self.local_total > 0xFFFFFFFF:
            return True         # the client broke the limit on purpose (<c_chan_window_adjust_overflow>): no amount can satisfy the constraint any more, and a constraint that nothing satisfies made the driver search for the next message for 286 s
        return self.local_total + amount <= 0xFFFFFFFF

    def nfc_in_effect(self):
        """rfc8308 §3.3: both sides sent no-flow-control and at least one of them 'p'."""
        return "c" in self.nfc and "s" in self.nfc and b"p" in (self.nfc["c"], self.nfc["s"])

    # --- used by the converters ---
    def seal(self, body):
        """The packet body (padding_length || payload || padding) sealed for the next client packet."""
        with self.lock:
            aead, iv, ctr = self.c2s.cipher
            n = len(body)
            return aead.encrypt(iv + struct.pack(">Q", ctr), body, u32(n))

    def wire(self, body):
        """The packet as the client sends it: packet_length, encrypted padding_length..padding, tag or mac (body = padding_length || payload || padding)."""
        with self.lock:
            c = self.c2s.ctr
            if c is None:
                return u32(len(body)) + self.seal(body)
            plain = u32(len(body)) + bytes(body)
            full = plain if len(plain) % c["bs"] == 0 or c["mode"] != "cbc" else plain + os.urandom(c["bs"] - len(plain) % c["bs"])
            enc = self._crypt(c, full, False)[:len(plain)]       # (a packet that breaks the alignment keeps the declared length: its last block is cut)
            mac = hmac.new(c["mackey"], u32(self.c2s.seq) + plain, c["hash"]).digest()[:c["maclen"]]
            LENMAP[enc[:4]] = lenmap_entry(len(body), c["maclen"], c["bs"])
            return enc + mac

    def unseal(self, ct):
        with self.lock:
            return self.plain_by_ct.get(bytes(ct), b"")

def ssh_state():
    return Client.instance().ssh

def kex_gen_qc_compressed():
    """RFC 5656 §4 / SEC1 §2.3.3: Q_C as a compressed point (prefix 02/03 and x) for the EC curves; the curve25519/448 methods have no compressed form (the normal value)."""
    st = ssh_state()
    alg = st.kex_alg or "curve25519-sha256"
    if alg not in CURVES:
        return kex_gen_qc()
    priv = ec.generate_private_key(CURVES[alg]())
    pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    PRIVATE_KEYS[pub] = priv
    return pub


def kex_gen_qc():
    """Fresh ephemeral public value for the negotiated ECDH-family method (RFC 5656 §4, RFC 8731 §3)."""
    st = ssh_state()
    alg = st.kex_alg or "curve25519-sha256"
    if alg == "ecmqv-sha2":
        return kex_gen_qc_ecmqv()       # rfc5656 §5: a point of the curve of the host key (a guessed packet of a server that supports ecmqv-sha2)
    if alg not in CURVES and not alg.startswith("curve"):
        alg = "curve25519-sha256"       # no ECDH method was negotiated (a request that breaks the negotiation): a valid curve25519 value
    if alg.startswith("curve25519"):
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    elif alg == "curve448-sha512":
        priv = x448.X448PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        priv = ec.generate_private_key(CURVES[alg]())
        pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    PRIVATE_KEYS[pub] = priv
    return pub

def dh_gen_e():
    """e = g^x mod p (RFC 4253 §8) for the negotiated MODP group, as the content of an mpint; 1 < e < p-1 (RFC 8268 §4)."""
    st = ssh_state()
    alg = st.kex_alg if st.kex_alg in DH_GROUPS else "diffie-hellman-group14-sha256"
    p = MODP_PRIMES[DH_GROUPS[alg][1]]
    while True:
        x = int.from_bytes(os.urandom(64), "big") % ((p - 1) // 2 - 2) + 2
        e = pow(2, x, p)
        if 1 < e < p - 1:
            break
    content = e.to_bytes((e.bit_length() + 8) // 8, "big")
    DH_PRIVATE[content] = x
    return content

def gex_gen_e():
    """e = g^x mod p for the group the server returned (RFC 4419 §3), 1 < e < p-1 (C90)."""
    st = ssh_state()
    p, g = st.gex_p or MODP_PRIMES[2048], st.gex_g or 2
    while True:
        x = int.from_bytes(os.urandom(64), "big") % ((p - 1) // 2 - 2) + 2
        e = pow(g, x, p)
        if 1 < e < p - 1:
            break
    content = e.to_bytes((e.bit_length() + 8) // 8, "big")
    DH_PRIVATE[content] = x
    return content

def seal_body(plain):
    return ssh_state().seal(bytes(plain))

def unseal_body(ct):
    return ssh_state().unseal(bytes(ct))

class ClientNetworkParty(NetworkParty):
    """Observes the connection (nothing is altered): keeps the SSH state of RFC 4253 for the converters."""
    def __init__(self, *args, **kwargs):
        self.ssh = SshState()
        super().__init__(*args, **kwargs)

    def send(self, message, recipient):
        data = message.to_bytes(encoding="utf-8") if isinstance(message, DerivationTree) else (
            message.encode() if isinstance(message, str) else message)
        self.ssh.feed("c2s", data)      # observed before the bytes leave: the server's reply may arrive on the receiving thread at once
        super().send(message, recipient)

    def receive(self, message, sender):
        if message is None:
            message = CLOSED_MARK
        else:
            self.ssh.feed("s2c", message)
        super().receive(message, sender)

# ---------------------------------------------------------------------------------------------------------------
# Generators (values of single nonterminals), constraint helpers and converters used by the rules below
# ---------------------------------------------------------------------------------------------------------------
import random
import zlib
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

# the test key of the client (its public half is configured as authorized key in each server's image)
TEST_KEY = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
TEST_PUB = TEST_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def int_of(x):
    return bytes(x)[0]


def padlen_for(payload_len, block, minpad=4):
    """padding_length so that packet_length||padding_length||payload||padding is a multiple of block (RFC 4253 §6)."""
    base = 4 + 1 + payload_len
    pad = block - (base % block)
    while pad < minpad:
        pad += block
    extra = ((payload_len * 2654435761) >> 9) % 4          # 0..3 more blocks of padding, a function of the length (the where constraint must give the same value each time it is evaluated)
    while extra and pad + extra * block > 255:
        extra -= 1
    return bytes([pad + extra * block])


def packet_ok(pkt_len, padlen, payload):
    """RFC 4253 §6: padding_length >= 4, packet_length consistent, total a multiple of 8 before encryption."""
    n, pad, pl = from_u32(bytes(pkt_len)), int_of(padlen), len(bytes(payload))
    return pad >= 4 and n == 1 + pl + pad and (n + 4) % 8 == 0


def _st():
    try:
        return Client.instance().ssh
    except Exception:
        global _FALLBACK
        try:
            return _FALLBACK
        except NameError:
            _FALLBACK = SshState()
            return _FALLBACK


ssh_state = _st


def _frame(payload, block):
    payload = bytes(payload)
    off = 4 if ssh_state().c2s.ctr is not None else 0       # rfc4253 §6: with an encrypted packet_length the whole packet (length included) is a multiple of the block size
    pad = block - ((1 + len(payload) + off) % block)
    while pad < 4:
        pad += block
    pad += block * random.choice((0, 0, 1, 2, 3))           # padding of 4..255 bytes (RFC 4253 §6), also more than the minimum
    while pad > 255:
        pad -= block
    return bytes([pad]) + payload + os.urandom(pad)


def _cpay(payload):
    """RFC 4253 §6.2: the payload compressed with the client's deflate stream (Z_SYNC_FLUSH after each packet) while compression is in
    effect. The stream itself advances only when the observer sees the packet leave (SshState._step), so a payload that is generated
    but not sent changes nothing."""
    payload = bytes(payload)
    st = ssh_state()
    if not st.zact_c2s or st.zc is None:
        return payload
    cand = st.zc.copy()
    out = cand.compress(payload) + cand.flush(zlib.Z_SYNC_FLUSH)
    if len(st.zpending) > 256:
        st.zpending.clear()
    st.zpending[out] = payload
    return out


def seal_packet(payload):
    """RFC 5647 §7.2 / RFC 4253 §6: padding, then AES-GCM with the packet_length as additional data."""
    if SSH_DEBUG:
        import sys, time
        print("SSH_DEBUG seal", round(time.time() % 10000, 2), bytes(payload)[:1], file=sys.stderr, flush=True)
    payload = _cpay(payload)
    body = _frame(payload, 16)
    return ssh_state().wire(body)


def seal_packet_rx(payload):
    return b""      # packets of the server are never generated


def unseal_packet(pkt):
    """The payload of a received encrypted packet (the observer decrypted it on arrival), or b'' if the packet is
    malformed (padding_length < 4 or not a multiple of the block size: C7/C8/C113), which then does not parse."""
    pkt = bytes(pkt)
    if len(pkt) < 20:
        return b""
    body = ssh_state().unseal(pkt[4:])
    lm = LENMAP.get(pkt[:4])
    off = 4 if lm is not None else 0       # an encrypted packet_length counts to the block size (rfc4253 §6)
    bs = lm[2] if lm is not None and len(lm) > 2 else 16       # block size of the cipher of the packet (8 for 3des, blowfish, cast128, idea)
    if len(body) < 5 or body[0] < 4 or (len(body) + off) % bs or body[0] > len(body) - 1:
        if SSH_DEBUG:
            import sys
            print("SSH_DEBUG unseal rejected", len(pkt), body[:40], file=sys.stderr, flush=True)
        return b""
    return ssh_state().pay_by_ct.get(bytes(pkt[4:]), body[1:len(body) - body[0]])      # decompressed when compression is in effect


def pick_user():
    st = ssh_state()
    if not getattr(st, "user", None):
        st.user = random.choice(SSH_USERS).encode()
    return st.user


def wrong_user():
    return ("x" + "".join(random.choice("abcdefghij") for _ in range(random.randint(3, 9)))).encode()


def valid_password():
    return SSH_VALID_PASSWORD.encode()


def wrong_password():
    return ("w" + "".join(random.choice("abcdefghijklmnop0123") for _ in range(random.randint(2, 9)))).encode()


def valid_password_string():
    return ssh_string(valid_password())


def wrong_password_string():
    return ssh_string(wrong_password())


def pick_exec():
    return random.choice(SSH_EXEC_COMMANDS).encode()


def pick_subsystem():
    return random.choice(SSH_SUBSYSTEMS).encode()


def forward_port():
    return u32(random.choice(SSH_FORWARD_PORTS))


def new_local_channel():
    st = ssh_state()
    st.local_channel = random.randint(0, 1 << 30)
    st.local_channels.add(st.local_channel)
    return u32(st.local_channel)


def reuse_local_channel():
    """RFC 4254 §5.3: 'The party may then reuse the channel number': the number of a channel the server closed (recorded by the observer); a fresh number while none is closed."""
    st = ssh_state()
    if st.closed_local:
        st.local_channel = random.choice(st.closed_local)
        return u32(st.local_channel)
    return new_local_channel()


def _conf_in(t):
    """The last SSH_MSG_CHANNEL_OPEN_CONFIRMATION (a tree of <s_chan_open_conf>) inside t, in message order."""
    sym = str(getattr(t, "symbol", ""))
    if sym == "<s_chan_open_conf>":
        return t
    for c in reversed(list(t.children)):
        h = _conf_in(c)
        if h is not None:
            return h
    return None


_FLOW_MSGS = ("<s_chan_open_conf>", "<s_chan_window_adjust>", "<c_chan_data>", "<c_chan_data_big>", "<c_chan_data_huge>", "<c_chan_data_over>", "<c_chan_ext_data>")


def _collect_msgs(t, out):
    """The channel messages inside t in message order (the converter sources are no children: only the messages themselves are visited)."""
    if str(getattr(t, "symbol", "")) in _FLOW_MSGS:
        out.append(t)
        return
    for c in t.children:
        _collect_msgs(c, out)


def _earlier_msgs(x):
    """The channel messages that precede x in the derivation tree, in message order: the states nest, so every earlier message lies in a left sibling of
    an ancestor of x (a converter source <p_c_...> is a tree of its own whose parent is the message: climb through it)."""
    chain = []
    node = x
    while node.parent is not None:
        par = node.parent
        kids = list(par.children)
        idxs = [i for i, k in enumerate(kids) if k is node]
        if idxs:
            chain.append(kids[:idxs[0]])
        node = par
    out = []
    for left in reversed(chain):
        for sib in left:
            _collect_msgs(sib, out)
    return out


def _payload_tree(msg):
    src = [t for t in msg.sources if str(t.symbol).startswith("<p_")]
    return src[0]


def chan_remote_of(x):
    """RFC 4254 §5.1: the recipient channel of a message of the client is the sender channel of the OPEN_CONFIRMATION that opened the channel: the nearest one that precedes the message in the
    derivation tree. Nothing is read from the observer: without such a message (no channel open yet) the value is zero."""
    try:
        msgs = _earlier_msgs(x)
        for m in reversed(msgs):
            if str(m.symbol) == "<s_chan_open_conf>":
                fields = [c for c in _payload_tree(m).children if str(c.symbol) == "<u32>"]
                return bytes(fields[1])
    except Exception as e:
        if SSH_DEBUG:
            import sys
            import traceback
            print("SSH_DEBUG chan_remote_of failed", repr(e), file=sys.stderr, flush=True)
            traceback.print_exc()
    return u32(0)


def chan_flow_of(x):
    """RFC 4254 §5.1/§5.2: (window that is left, maximum packet size, number of earlier channel messages) of the channel that the nearest preceding OPEN_CONFIRMATION opened, all read from the derivation tree:
    the window and the maximum packet size of that message (fields 3 and 4 after the message type, which the where equalities of the data strings tie to), plus the bytes of the WINDOW_ADJUSTs that follow it
    for this channel, minus the data bytes (CHANNEL_DATA and CHANNEL_EXTENDED_DATA) that the client sent to it since (§5.2: both count against the window)."""
    try:
        msgs = _earlier_msgs(x)
        ci = None
        for i in range(len(msgs) - 1, -1, -1):
            if str(msgs[i].symbol) == "<s_chan_open_conf>":
                ci = i
                break
        if ci is None:
            return None
        f = [bytes(c) for c in _payload_tree(msgs[ci]).children if str(c.symbol) == "<u32>"]
        mine, remote = f[0], f[1]
        left, maxpkt = int.from_bytes(f[2], "big"), int.from_bytes(f[3], "big")
        for m in msgs[ci + 1:]:
            kids = list(_payload_tree(m).children)
            if str(m.symbol) == "<s_chan_window_adjust>":
                u = [bytes(c) for c in kids if str(c.symbol) == "<u32>"]
                if u[0] == mine:
                    left += int.from_bytes(u[1], "big")
            else:
                rec = [bytes(c) for c in kids if str(c.symbol) == "<chan_recip>"]
                if rec and rec[0] == remote:
                    left -= len(bytes(kids[-1].children[-1]))
        if SSH_DEBUG:
            import sys
            st = ssh_state()
            print("SSH_DEBUG chan_flow_of tree", max(left, 0), maxpkt, "observer", st.remote_total, st.remote_maxpkt, file=sys.stderr, flush=True)
        return max(left, 0), maxpkt, len(msgs)
    except Exception as e:
        if SSH_DEBUG:
            import sys
            import traceback
            print("SSH_DEBUG chan_flow_of failed", repr(e), file=sys.stderr, flush=True)
            traceback.print_exc()
    return None


def big_text_of(x):
    """Data filling the largest packet the peer accepts: at most its window that is left, its maximum packet size and 4096 bytes (the window and the maximum packet size are those of the OPEN_CONFIRMATION)."""
    fl = chan_flow_of(x)
    if fl is None:
        return b"d"
    left, mp, _ = fl
    n = min(4096, 4096 if ssh_state().nfc_in_effect() else left, max((mp or 4096) - 64, 1))      # rfc4254 §5.2: only what the window still allows
    return b"d" * max(n, 1)


def huge_text_of(x):
    """Data filling a packet of the size RFC 4253 §6.1 requires (32768 bytes of payload): as much as the window that is left and the maximum packet size allow, at most 32759 bytes (CHANNEL_DATA payload = 9 + 32759 = 32768 bytes)."""
    fl = chan_flow_of(x)
    if fl is None:
        return b"h"
    left, mp, _ = fl
    n = min(32759, 32759 if ssh_state().nfc_in_effect() else left, mp or 32768)   # rfc8308 §3.3: with no-flow-control in effect the window is meaningless; rfc4254 §5.2: otherwise only what the window still allows
    return b"h" * max(n, 1)


def over_text_of(x):
    """RFC 4254 §5.2: one byte more than the window that is left or the maximum packet size allows (at most 33000 bytes: a packet of that size is still framed)."""
    fl = chan_flow_of(x)
    if fl is None:
        return b"o"
    left, mp, _ = fl
    lim = min(left, mp or 32768)
    return b"o" * max(min(lim + 1, 33000), 1)


def chan_data_text_of(x):
    """RFC 4254 §5.2: printable channel data of 1 to 64 bytes, at most what the window that is left and the maximum packet size allow; the length is a function of the number of earlier messages (the same value at every evaluation)."""
    fl = chan_flow_of(x)
    if fl is None:
        return b"x"
    left, mp, k = fl
    avail = 64 if ssh_state().nfc_in_effect() else min(64, left, max((mp or 64) - 64, 1))
    rnd = random.Random(k * 7919 + 17)
    n = rnd.randint(1, max(avail, 1))
    return bytes(rnd.choice(range(0x20, 0x7f)) for _ in range(n))


def open_conf_ok(x):
    """RFC 8308 §3.3: when no-flow-control is in effect an implementation MUST refuse to open more than one simultaneous channel: a second OPEN_CONFIRMATION then breaks the MUST (the state is read at the moment the received message is complete)."""
    st = ssh_state()
    return not (st.nfc_in_effect() and st.open_n >= 2)


def window_add_ok(x):
    """rfc4254 §5.2: the bytes to add keep the window the client granted within 2^32 - 1 (C81)."""
    try:
        return ssh_state().window_add_ok(int.from_bytes(bytes(x)[:4], "big"))
    except Exception:
        return True


def pick_window():
    return u32(random.choice([0x200000, 0x100000, 65536, 2048]))


def pick_maxpkt():
    return u32(random.choice([32768, 16384, 4096, 1024]))


def pick_window_add():
    return u32(random.choice([1, 1024, 65536, 0x100000]))


def pick_dim():
    return u32(random.choice([0, 24, 80, 132, 640]))


def pick_break_len():
    return u32(random.choice([0, 100, 500, 3000]))


def gss_oid_string():
    return ssh_string(bytes.fromhex("06092a864886f712010202"))


# the RSA test key of the client (rsa-sha2-256 / rsa-sha2-512 signed requests, RFC 8332); its public half is an authorized key of the servers
TEST_RSA_KEY = serialization.load_pem_private_key(b"""-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDI1Dk0IWiS/ZOz
GwTNtM1kEEcLZAlEacQjc2KisgIIbh7U9J3BssX0XDFXGyCm7jPzGLHEGU+hzvpa
1anUhNleyrp5kbhaNosMMc+9nG6CxMfa0b5paWidIbSn5oArNqtTwbJyv368U54r
C8upGrbCMJXKYdT68YrsOROipC0eFn+HS6YJ1t+tzb5tgRnXGlI8+4griuhAaueO
lTOoT33Ry6a7oWUS+77GkF4mdlWBgkGqFoLTj6lZlyLGkUWVT5gW9EffL4rpkQ3H
Tt2yJNTdOgl6rRZNqyEvuL3C3/GMZl8/otVqTrF55Wzc4F2KAuRMAF7QOt7/LuzI
Zyd9bNVlAgMBAAECggEAJsAYV5A4suAd7zm/6AdCeFPRuYdwaFR2JZb+icEKNmE1
LscSZ40cuCVP2exglQUyXe4+YsW1gVXEJeHDVr/Zh3pbl9h/t1x94Pj9iisUgcQB
gh3lfUZ7CpK13o3R3kS6szsVOSHtDN6fjtPEVNlUOU0Rog7VfyQ7N5Bd0wyVrg+2
j1O6tJWChJd6HmjeuVhGSDRagHtRdVbG09VwB7ommPydLlBbz5nrSZbqckN7jTfa
tSisO8PXKS84RHH6/cni537lUs0a2XwAZ3QKTUP6PnJ2es2mH4qPUpV9Zy5O7fMX
TH0PZGecywSeWT31K8RxBuCF0/BuaXyI2p7yeefnsQKBgQDy3F8zItvj4bzaQuAF
VBI/Scq2UwAsqgLJWSc7xoJ71/89NlanSy6oYO6Z11NKGdkIUCzFnKr+3G41t0FY
VdkjkAH3GVmANYNTqzu8+NTj5R78NP+X55d3zUmr6Mefl8OTSIlP9LR8BmEvwd2M
lgPUF9xBsnZHtxTl0etRKGgHmQKBgQDTsbWyg4koWlfqEe5rxVJbraDboJHmhcqd
EVawpiB9JleHK4R+9opqOow8edqaltUQjv8Eo0UXYf6OOMcbRzLTM8bS/ZnC3Utc
+fbPmTq8MZNBEnT2fplg3cbCKBUEoIfD95QK5pidmH6iOpibIQHkPJJkBd090DnN
z1M3CEErrQKBgQCHLT4X+mkmODmjyuFiVd8qNuqL/Tr1oVOXuvXpgZ6TTDCXY61r
xJ8dvYZRPtbvQd/Zjra8720GGq+FWpEWmAIal0dgwE1e3WpRodfIYUAt8RQEEYPK
i291kWBWPWUPYavMSO2VAYGMHwjtSh0E6WMMJJPGRY0sca1CFkvCipkM0QKBgBSB
RiRAcWyjM5jMm9d8iXmv28DqULePhgyovUjnDoaQzDGfmXniz41yllrVQsNukLzF
3RXJ6stVBp8oCMEvqFCk10FgpyAk50PeQnXhVbsc4jKPYxztLlYfpTzxPPfxxLTK
qmBT7bx2JO351wZPsCs3YsalesSeArtYtarC9e0RAoGBAIRpWHoEpT33hMykJ5rB
/gTHIMrZi+t6idvBlg/+cr7gspxcJWA6q/2dxgNesircAtOwW0sMPH3aQXG6dswO
1LbRF1Y6Wz6dVJNZDlP5dnRo8QUqpxeuafOTtIlyZsHxZxaCoKZpThq1HPHoQvnv
kKQINI05RFeDah6UORjceQTC
-----END PRIVATE KEY-----
""", password=None)


def _rsa_blob():
    nums = TEST_RSA_KEY.public_key().public_numbers()
    return ssh_string(b"ssh-rsa") + mpint(nums.e) + mpint(nums.n)


def rsa_blob_field():
    """RFC 4252 §7 / RFC 4253 §6.6: the string holding the ssh-rsa public key blob of the RSA test key."""
    return ssh_string(_rsa_blob())


def rsa_sig_value(req_algo, sig_algo):
    """RFC 8332 §3.2: the 256-byte RSASSA-PKCS1-v1_5 signature over the session identifier and the request fields, whose 'public key algorithm name'
    is req_algo; sig_algo names the hash (rsa-sha2-256: SHA-256, rsa-sha2-512: SHA-512). The grammar builds the signature blob around it
    (string algorithm name, string signature)."""
    st = ssh_state()
    user = pick_user()
    data = (ssh_string(st.session_id or b"") + b"\x32" + ssh_string(user) + ssh_string(b"ssh-connection") +
            ssh_string(b"publickey") + b"\x01" + ssh_string(req_algo.encode()) + ssh_string(_rsa_blob()))
    h = hashes.SHA512() if sig_algo == "rsa-sha2-512" else hashes.SHA256()
    return TEST_RSA_KEY.sign(data, asym_padding.PKCS1v15(), h)


def _blob():
    return ssh_string(b"ssh-ed25519") + ssh_string(TEST_PUB)


def test_pubkey_blob_string():
    return ssh_string(_blob())


def random_pubkey_blob_string():
    other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return ssh_string(ssh_string(b"ssh-ed25519") + ssh_string(other))


def pubkey_signature_value():
    """RFC 4252 §7: the 64-byte Ed25519 signature over the session identifier and the request fields."""
    return pubkey_signature_string()[-64:]


def pubkey_signature_string():
    """RFC 4252 §7: signature over the session identifier and the request fields."""
    st = ssh_state()
    user = pick_user()
    data = (ssh_string(st.session_id or b"") + b"\x32" + ssh_string(user) + ssh_string(b"ssh-connection") +
            ssh_string(b"publickey") + b"\x01" + ssh_string(b"ssh-ed25519") + ssh_string(_blob()))
    sig = TEST_KEY.sign(data)
    return ssh_string(ssh_string(b"ssh-ed25519") + ssh_string(sig))


def bad_signature_string():
    return ssh_string(ssh_string(b"ssh-ed25519") + ssh_string(os.urandom(64)))


def not_none_listed(nl):
    """RFC 4252 §5.2/§5: 'none' must not be listed as supported in USERAUTH_FAILURE."""
    return b"none" not in bytes(nl)[4:].split(b",")


def prompt_nonempty(p):
    """RFC 4256 §3.2: prompt fields must not be empty strings."""
    return bytes(p)[:4] != b"\x00\x00\x00\x00"


def chan_is_ours(c):
    st = ssh_state()
    return not st.local_channels or int.from_bytes(bytes(c), "big") in st.local_channels


def _verify_signature(ks, H, sigblob):
    """RFC 4253 §8 / §6.6: the signature is computed over the exchange hash H with the host key K_S."""
    try:
        ktype, o = read_string(ks, 0)
        stype, o2 = read_string(sigblob, 0)
        sig, _ = read_string(sigblob, o2)
        if ktype == b"ssh-ed25519":
            pub, _ = read_string(ks, o)
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, H)
            return stype == b"ssh-ed25519"
        if ktype == b"ssh-ed448":
            from cryptography.hazmat.primitives.asymmetric import ed448
            pub, _ = read_string(ks, o)
            ed448.Ed448PublicKey.from_public_bytes(pub).verify(sig, H)     # RFC 8709 §3
            return stype == b"ssh-ed448"
        if ktype.startswith(b"ecdsa-sha2-"):
            curve_name, o = read_string(ks, o)
            q, _ = read_string(ks, o)
            curve = {b"nistp256": ec.SECP256R1, b"nistp384": ec.SECP384R1, b"nistp521": ec.SECP521R1}[curve_name]
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve(), q)
            h = {b"nistp256": hashes.SHA256, b"nistp384": hashes.SHA384, b"nistp521": hashes.SHA512}[curve_name]  # RFC 5656 §6.2.1
            r, o3 = read_string(sig, 0)
            s, _ = read_string(sig, o3)
            if not (mpint_ok(r) and mpint_ok(s)):
                return False        # RFC 4251 §5 / RFC 5656 §3.1.2: r and s are mpints (C40, C41, C42)
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            pub.verify(encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big")), H, ec.ECDSA(h()))
            return stype == ktype
        if ktype == b"ssh-dss":
            from cryptography.hazmat.primitives.asymmetric import dsa
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            p, o = read_string(ks, o); q, o = read_string(ks, o); g, o = read_string(ks, o); y, _ = read_string(ks, o)
            if not all(mpint_ok(x) for x in (p, q, g, y)):
                return False        # RFC 4251 §5 / RFC 4253 §6.6: the key parts are mpints (C40, C41, C42)
            nums = dsa.DSAPublicNumbers(int.from_bytes(y, "big"), dsa.DSAParameterNumbers(int.from_bytes(p, "big"), int.from_bytes(q, "big"), int.from_bytes(g, "big")))
            r, s2 = int.from_bytes(sig[:20], "big"), int.from_bytes(sig[20:40], "big")
            nums.public_key().verify(encode_dss_signature(r, s2), H, hashes.SHA1())
            return stype == b"ssh-dss"
        if ktype == b"ssh-rsa":
            e, o = read_string(ks, o)
            n, _ = read_string(ks, o)
            if not (mpint_ok(e) and mpint_ok(n)):
                return False        # RFC 4251 §5 / RFC 4253 §6.6: e and n are mpints (C40, C41, C42)
            pub = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
            h = {b"ssh-rsa": hashes.SHA1, b"rsa-sha2-256": hashes.SHA256, b"rsa-sha2-512": hashes.SHA512}[stype]
            pub.verify(sig, H, asym_padding.PKCS1v15(), h())
            return True
        return False
    except (InvalidSignature, Exception):
        return False


def mpint_ok(b):
    """RFC 4251 §5 mpint content: positive (first byte < 0x80) and no unnecessary leading 0x00 / 0xFF byte (C40, C41)."""
    b = bytes(b)
    if not b:
        return True
    if b[0] >= 0x80 or b == b"\x00":
        return False        # negative values are not used by the key exchange; zero is the empty string (C42)
    return not (len(b) > 1 and b[0] == 0 and b[1] < 0x80)


def kex_reply_ok(msg):
    """RFC 4253 §8: the signature in the key exchange reply is computed over the exchange hash H (C32)."""
    st = ssh_state()
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        pad = raw[4]
        payload = raw[5:4 + n - pad]
        ks, o = read_string(payload, 1)
        qs, o = read_string(payload, o)
        sig, o = read_string(payload, o)
    except Exception:
        return False
    if st.H is None:
        return False
    try:
        stype = read_string(sig, 0)[0].decode()
    except Exception:
        return False
    if st.hostkey_alg and stype != st.hostkey_alg and not (stype == "ssh-rsa" and st.hostkey_alg == "ssh-rsa"):
        return False        # RFC 4253 §7.1: the negotiated host key algorithm is the one used (C24)
    try:
        kt, o2 = read_string(ks, 0)
        kt = kt.decode()
        if st.hostkey_alg and kt != ("ssh-rsa" if st.hostkey_alg.startswith("rsa-sha2-") else st.hostkey_alg):
            return False    # RFC 4253 §6.6 / RFC 8332 §3: the key blob has the type of the negotiated host key algorithm (rsa-sha2-* use ssh-rsa keys)
        if kt.startswith("ecdsa-sha2-") and read_string(ks, o2)[0].decode() != kt[len("ecdsa-sha2-"):]:
            return False    # RFC 5656 §3.1: the curve identifier of the key blob is the one of the key type name
    except Exception:
        return False
    ok = _verify_signature(ks, st.H, sig)
    if not ok and SSH_DEBUG:
        import sys
        print("SSH_DEBUG kex_reply_ok failed", st.kex_alg, st.hostkey_alg, "ks", ks.hex(), "sig", sig.hex(), "H", st.H.hex(), "qs", len(qs), file=sys.stderr, flush=True)
    return ok


def namelist_ok(x):
    """RFC 4251 §5: every name has non-zero length, contains no comma, US-ASCII, no NUL; RFC 4251 §6: printable, at most 64
    characters, local names (name@domain) have exactly one '@' followed by a fully qualified domain name."""
    import re as _re
    body = bytes(x)[4:]
    if not body:
        return True
    for n in body.split(b","):
        if not n or len(n) > 64 or not all(0x21 <= c <= 0x7e for c in n):
            return False
        if b"@" in n:
            local, _, domain = n.partition(b"@")
            if not local or b"@" in domain or _re.fullmatch(rb"([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", domain) is None:
                return False
    return True


def kexinit_lists_ok(msg):
    """RFC 4253 §7.1 / RFC 4462 §5 on a received plaintext KEXINIT: algorithm lists non-empty (C20), "null" host key only alone (C104)."""
    try:
        raw = bytes(msg)
        payload = raw[5:4 + from_u32(raw) - raw[4]]
        o = 17
        for i in range(10):
            v, o = read_string(payload, o)
            if i < 8 and not v:
                return False
            if i == 1 and b"null" in v.split(b",") and len(v.split(b",")) > 1:
                return False
        return True
    except Exception:
        return False


def server_indicator_ok(msg):
    """RFC 8308 §2.1: a server's kex_algorithms may carry ext-info-s but never ext-info-c."""
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        payload = raw[5:4 + n - raw[4]]
        names, _ = name_list(payload, 17)
        return "ext-info-c" not in names
    except Exception:
        return False


def utf8_ok(x):
    """RFC 3629 §4 / RFC 4251 §5: the string is valid UTF-8."""
    try:
        bytes(x)[4:].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def langtag_ok(x):
    """RFC 5646 §2.1: language tag of alphanumerics separated by '-' (empty = no tag)."""
    import re as _re
    body = bytes(x)[4:]
    return body == b"" or _re.fullmatch(rb"[A-Za-z0-9]{1,8}(-[A-Za-z0-9]{1,8})*", body) is not None or _re.fullmatch(rb"[A-Za-z0-9-]{1,64}", body) is not None


def _logged(f):
    def wrapper(*a):
        try:
            r = f(*a)
        except Exception as e:
            r = False
            if SSH_DEBUG:
                import sys
                print("SSH_DEBUG constraint exception", f.__name__, repr(e), file=sys.stderr, flush=True)
        if not r and SSH_DEBUG:
            import sys
            st = ssh_state()
            print("SSH_DEBUG constraint false", f.__name__, "alg", st.kex_alg, st.hostkey_alg, "gex", st.gex_req, (st.gex_p or 0).bit_length(), "H", (st.H or b"").hex()[:12], "Kbits", (st.K or 0).bit_length(), "Qc", len(st.q_c or b""), [bytes(x)[:30] for x in a], file=sys.stderr, flush=True)
        return r
    wrapper.__name__ = f.__name__
    return wrapper


for _n in ("packet_ok", "kexinit_lists_ok", "server_indicator_ok", "namelist_ok", "utf8_ok", "langtag_ok", "not_none_listed", "prompt_nonempty", "chan_is_ours", "kex_reply_ok"):
    globals()[_n] = _logged(globals()[_n])


def dh_f_ok(msg):
    """RFC 8268 §4 / RFC 4253 §8: 1 < f < p-1 (C33, C90, C93)."""
    st = ssh_state()
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        pad = raw[4]
        payload = raw[5:4 + n - pad]
        ks, o = read_string(payload, 1)
        fb, o = read_string(payload, o)
        p = MODP_PRIMES[DH_GROUPS[st.kex_alg][1]]
        minimal = not (len(fb) > 1 and ((fb[0] == 0 and fb[1] < 0x80) or (fb[0] == 0xff and fb[1] >= 0x80)))   # RFC 4251 §5 mpint (C40-C42)
        return minimal and fb[0] < 0x80 and 1 < int.from_bytes(fb, "big") < p - 1
    except Exception:
        return False


def fields_ok(payload, schema):
    """Checks the fields of a received payload against RFC 4251 §5 formats; schema letters:
    S string, N name-list, M name-list without 'none' (RFC 4252 §5.2), U UTF-8 string, L language tag, B boolean,
    b boolean FALSE, I uint32, R uint32 >= 1 (reason codes, RFC 4250 §4.2.1), C our channel number, 3 uint32 == 3,
    A public key algorithm listed in the server's server-sig-algs (C117), X string 'exit-status', Y any other channel request name, Z 'exit-signal', x 'xon-xoff', G any global request name but 'elevation', p boolean TRUE, J window adjust within 2^32-1, P keyboard-interactive prompts (RFC 4256 §3.2), E extension pairs
    (RFC 8308 §2.3), * any rest."""
    if schema == "K":
        return kexinit_fields_ok(payload, False)
    if schema == "k":
        return kexinit_fields_ok(payload, True)
    if schema == "Q":
        return kex_payload_ok(payload)
    if schema == "g":
        return gex_group_payload_ok(payload)
    b = bytes(payload)[1:]
    o = 0
    try:
        def u32_(): 
            nonlocal o
            v = struct.unpack(">I", b[o:o + 4])[0]
            o += 4
            return v
        def str_():
            nonlocal o
            n = u32_()
            if o + n > len(b):
                raise ValueError("string")
            v = b[o:o + n]
            o += n
            return v
        class Ctx:
            pass
        for ch in schema:
            if ch == "*":
                o = len(b)
            elif ch == "S":
                str_()
            elif ch in "NM":
                v = str_()
                class W_: 
                    pass
                if not namelist_ok(ssh_string(v)):
                    return False
                if ch == "M" and (b"none" in v.split(b",") or b"gssapi-keyex" in v.split(b",")):
                    return False        # RFC 4252 §5.2 'none' is never listed; RFC 4462 §4 gssapi-keyex only after a GSS-API key exchange (C101)
            elif ch == "U":
                str_().decode("utf-8")
            elif ch == "L":
                if not langtag_ok(ssh_string(str_())):
                    return False
            elif ch == "B":
                o += 1
                if o > len(b):
                    return False
            elif ch == "b":
                if b[o] != 0:
                    return False
                o += 1
            elif ch == "p":
                if b[o] == 0:
                    return False
                o += 1
            elif ch == "A":
                v = str_()      # RFC 8308 §3.1: the algorithm a PK_OK names is one of the server's server-sig-algs (C117)
                sa = ssh_state().server_sig_algs
                if sa is not None and v not in sa:
                    return False
            elif ch == "T":
                # rfc4252 §7: PK_OK carries the algorithm name and the key blob of the query (C117 for the algorithm)
                al = str_()
                bl = str_()
                st_ = ssh_state()
                sa = st_.server_sig_algs
                if sa is not None and al not in sa:
                    return False
                if st_.pk_query is not None and (al, bl) != st_.pk_query:
                    return False
            elif ch == "F":
                # rfc4252 §5.1: partial success is TRUE iff the request was successfully processed. A signed publickey request for a key that was shown
                # acceptable (PK_OK) with a signature of the requested algorithm meets both checks of rfc4252 §7: it MUST be accepted (C59, C64, C67)
                if ssh_state().pk_signed_ok and b[o] == 0:
                    return False
                o += 1
            elif ch == "D":
                # rfc8308 §3.1: the algorithm of a signed publickey request that was accepted is listed in the server-sig-algs of the server (C117)
                st_ = ssh_state()
                if st_.pk_signed_algo is not None and st_.server_sig_algs is not None and st_.pk_signed_algo not in st_.server_sig_algs:
                    return False
            elif ch == "J":
                v = u32_()
                if not ssh_state().adjust_ok(v):
                    return False
            elif ch == "I":
                u32_()
            elif ch == "R":
                if u32_() == 0:
                    return False
            elif ch == "y":
                if str_() in (b"forwarded-tcpip", b"x11"):
                    return False        # these two channel types have rules of their own
            elif ch == "3":
                if u32_() != 3:
                    return False
            elif ch == "C":
                if not chan_is_ours(u32(u32_())):
                    return False
            elif ch == "X":
                if str_() != b"exit-status":
                    return False
            elif ch == "Y":
                if str_() in (b"exit-status", b"exit-signal", b"xon-xoff"):
                    return False
            elif ch == "Z":
                if str_() != b"exit-signal":
                    return False
            elif ch == "x":
                if str_() != b"xon-xoff":
                    return False
            elif ch == "G":
                if str_() == b"elevation":
                    return False
            elif ch == "P":
                n = u32_()
                if n * 5 > len(b) - o:
                    return False
                for _ in range(n):
                    p = str_()
                    p.decode("utf-8")
                    if not p:
                        return False       # RFC 4256 §3.2: prompt fields must not be empty strings (C73)
                    o += 1
            elif ch == "E":
                n = u32_()
                if n * 8 > len(b) - o:
                    return False
                for _ in range(n):
                    str_()
                    str_()
        return o == len(b)
    except Exception:
        return False


fields_ok = _logged(fields_ok)


def kexinit_fields_ok(payload, flag=None):
    """RFC 4253 §7.1: ten name-lists (RFC 4251 §5), first_kex_packet_follows boolean and the reserved uint32; the
    payload ends there."""
    b = bytes(payload)
    try:
        o = 17
        for i in range(10):
            v, o = read_string(b, o)
            if not namelist_ok(ssh_string(v)):
                return False
            if i < 8 and not v:
                return False        # RFC 4253 §7.1: every algorithm name-list holds at least one name (C20); only the language lists may be empty
            if i == 1 and b"null" in v.split(b",") and len(v.split(b",")) > 1:
                return False        # RFC 4462 §5: "null" is advertised only if it is the only host key algorithm (C104)
        if flag is not None and (b[o] != 0) != flag:
            return False        # rfc4253 §7.1: first_kex_packet_follows is TRUE if and only if a guessed packet follows (C28, C29): the grammar separates the two forms
        return o + 5 == len(b)
    except Exception:
        return False


kexinit_fields_ok = _logged(kexinit_fields_ok)


def gex_group_payload_ok(payload):
    """The group of a GEX_GROUP payload (inside an encrypted packet): same check as gex_group_ok."""
    try:
        pb, o = read_string(bytes(payload), 1)
        gb, _ = read_string(bytes(payload), o)
        return int.from_bytes(pb, "big").bit_length() >= 2048 and mpint_ok(pb) and mpint_ok(gb) and pb != b"" and gb != b""
    except Exception:
        return False


def gex_group_ok(msg):
    """RFC 9142 §3.1 / RFC 4419 §3: the group returned by group exchange has a modulus of at least 2048 bits (C91) and well-formed
    mpints for p and g; no further property of g is required by the specification."""
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        payload = raw[5:4 + n - raw[4]]
        pb, o = read_string(payload, 1)
        gb, _ = read_string(payload, o)
        p, g = int.from_bytes(pb, "big"), int.from_bytes(gb, "big")
        return p.bit_length() >= 2048 and mpint_ok(pb) and mpint_ok(gb) and pb != b"" and gb != b""
    except Exception:
        return False


gex_group_ok = _logged(gex_group_ok)


def dh_f_ok(msg):
    """RFC 8268 §4 / RFC 4419 §3 / RFC 4253 §8: 1 < f < p-1 (C33, C90, C93); mpint syntax of RFC 4251 §5 (C40-C42)."""
    st = ssh_state()
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        payload = raw[5:4 + n - raw[4]]
        ks, o = read_string(payload, 1)
        fb, o = read_string(payload, o)
        p = st.gex_p if st.kex_alg in GEX_HASHES else MODP_PRIMES[DH_GROUPS[st.kex_alg][1]]
        minimal = not (len(fb) > 1 and ((fb[0] == 0 and fb[1] < 0x80) or (fb[0] == 0xff and fb[1] >= 0x80)))
        return minimal and fb[0] < 0x80 and 1 < int.from_bytes(fb, "big") < p - 1
    except Exception:
        return False


def kex_payload_ok(payload):
    """kex_reply_ok for a reply inside an encrypted packet (re-exchange): the signature over H with the host key."""
    st = ssh_state()
    try:
        pl = bytes(payload)
        ks, o = read_string(pl, 1)
        qs, o = read_string(pl, o)
        sig, o = read_string(pl, o)
        if o != len(pl) or st.H is None:
            return False
        if st.kex_alg in DH_GROUPS:     # RFC 8268 §4: 1 < f < p-1, minimal positive mpint
            p = MODP_PRIMES[DH_GROUPS[st.kex_alg][1]]
            if not (mpint_ok(qs) and qs and 1 < int.from_bytes(qs, "big") < p - 1):
                return False
        return _verify_signature(ks, st.H, sig)
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------------------------
# Requests that break a mandatory requirement: padding and framing of packets (RFC 4253 §6, RFC 5647 §7.2)
# ---------------------------------------------------------------------------------------------------------------
def padlen_lt4(payload_len):
    """RFC 4253 §6 (plain packet): padding_length 0..3, total still a multiple of 8 (breaks only the minimum of 4: C7)."""
    return bytes([(-(5 + payload_len)) % 8])


def padlen_misaligned(payload_len):
    """RFC 4253 §6 (plain packet): padding_length of at least 4 whose total is not a multiple of 8 (C8)."""
    return bytes([padlen_for(payload_len, 8, 4)[0] + 1])


def _frame_pad(payload, pad):
    payload = bytes(payload)
    return bytes([pad]) + payload + os.urandom(pad)


def seal_packet_pad_lt4(payload):
    """AES-GCM packet with padding_length < 4 whose body is still a multiple of 16 (C112, C7)."""
    payload = _cpay(payload)
    off = 4 if ssh_state().c2s.ctr is not None else 0
    body = _frame_pad(payload, (-(1 + len(bytes(payload)) + off)) % 16)
    return ssh_state().wire(body)


def seal_packet_misaligned(payload):
    """AES-GCM packet whose body is not a multiple of 16 (C113, C8)."""
    payload = _cpay(payload)
    pad = bytes(_frame(payload, 16))[0] + 1
    body = _frame_pad(payload, pad)
    return ssh_state().wire(body)


def seal_packet_clear(payload):
    """A packet whose padding_length, payload and padding are not encrypted (C12): the body in clear and a random tag."""
    body = _frame(_cpay(payload), 16)
    return u32(len(body)) + body + os.urandom(16)      # (with an encrypted packet_length the length is read from the plain text as it is: the server gets garbage)


def seal_packet_bad_tag(payload):
    """A packet whose mac (tag) is not the AES-GCM tag (C13)."""
    pkt = seal_packet(payload)
    return pkt[:-1] + bytes([pkt[-1] ^ 0x01])


def seal_packet_tag_short(payload):
    """A packet with a tag of 8 instead of 16 octets (C111)."""
    w = seal_packet(payload)
    return w[:len(w) - mac_n(w[:4]) + 8]


def compressed_ignore():
    """The payload of an IGNORE message compressed with zlib although no compression was negotiated (C10)."""
    import zlib
    return zlib.compress(b"\x02" + ssh_string(os.urandom(6)))


def recall_srv_open_channel():
    return u32(ssh_state().srv_open_channel)


def kbd_count(extra):
    """num-prompts of the observed INFO_REQUEST (+ extra); not clamped: fields_ok (schema P) limits the prompts of a received request to what its packet can hold (5 octets each)."""
    return ssh_state().num_prompts + extra


def kbd_resp_valid(extra=0, valid=True):
    """rfc4256 §3.4: num-responses followed by one string per response; num-prompts of the observed INFO_REQUEST (+ extra)."""
    n = kbd_count(extra)
    out = u32(n)
    for _ in range(n):
        out += ssh_string(valid_password() if valid else wrong_password())
    return out


def kbd_resp_bad():
    return kbd_resp_valid(0, False)


def kbd_resp_count():
    return kbd_resp_valid(1, True)


def kbd_list_ok(x, extra, valid):
    """The where of the INFO_RESPONSE token: the count equals num-prompts (+ extra) and the strings are well formed responses (the configured
    password for valid, any other value for the wrong ones)."""
    b = bytes(x)
    if len(b) < 4 or from_u32(b[:4]) != kbd_count(extra):
        return False
    o = 4
    for _ in range(from_u32(b[:4])):
        if o + 4 > len(b):
            return False
        n = from_u32(b[o:o + 4])
        o += 4
        v = b[o:o + n]
        if len(v) != n:
            return False
        if (v == valid_password()) != valid:
            return False
        o += n
    return o == len(b)


# ---------------------------------------------------------------------------------------------------------------
# Requests that break a mandatory requirement: key exchange values (RFC 5656 §4, RFC 8731 §3, RFC 8268 §4, RFC 4251 §5)
# ---------------------------------------------------------------------------------------------------------------
def qc_bad_len():
    """Q_C of the wrong length for the negotiated curve (C122, C106)."""
    alg = ssh_state().kex_alg or "curve25519-sha256"
    n = {"curve25519-sha256": 31, "curve448-sha512": 55}.get(alg, 33)
    return os.urandom(n)


def qc_off_curve():
    """Q_C of the right length for the negotiated NIST curve, but no point of the curve (C106)."""
    alg = ssh_state().kex_alg or "ecdh-sha2-nistp256"
    n = {"ecdh-sha2-nistp256": 32, "ecdh-sha2-nistp384": 48, "ecdh-sha2-nistp521": 66}.get(alg)
    if n is None:
        return b"\x04" + os.urandom(64)
    return b"\x04" + bytes([1]) * n + bytes([2]) * n


def qc_low_order():
    """The all-zero value of the negotiated Curve25519/448 (a low-order point: the shared secret is zero, C122)."""
    alg = ssh_state().kex_alg or "curve25519-sha256"
    return bytes(56 if alg == "curve448-sha512" else 32)


def _dh_p():
    st = ssh_state()
    alg = st.kex_alg if st.kex_alg in DH_GROUPS else "diffie-hellman-group14-sha256"
    return MODP_PRIMES[DH_GROUPS[alg][1]]


def _mp(n):
    return n.to_bytes((n.bit_length() + 8) // 8, "big") if n else b""


def gex_e_pm1():
    """p-1 of the group the server sent in GEX_GROUP (out of range, rfc4419 §3)."""
    p = ssh_state().gex_p or _dh_p()
    return _mp(p - 1)


def gex_e_ge_p():
    p = ssh_state().gex_p or _dh_p()
    return _mp(p + 1 + random.randint(0, 1 << 32))


def gex_e_zero_nonminimal():
    return b"\x00"


def dh_e_zero():
    """e = 0 encoded as an empty mpint string (out of range, C33)."""
    return b""


def dh_e_one():
    return b"\x01"


def dh_e_pm1():
    return _mp(_dh_p() - 1)


def dh_e_ge_p():
    return _mp(_dh_p() + 1 + random.randint(0, 1 << 32))


def dh_e_zero_nonminimal():
    """Zero as a string with one 0x00 byte instead of zero bytes (C42)."""
    return b"\x00"


def dh_e_extra_zero():
    """A valid e with an unnecessary leading 0x00 byte (C41)."""
    c = dh_gen_e()
    DH_PRIVATE[b"\x00" + c] = DH_PRIVATE[c]
    return b"\x00" + c


def dh_e_msb_set():
    """A valid e as bytes with the most significant bit set and no zero byte before it (C40)."""
    st = ssh_state()
    p = _dh_p()
    while True:
        x = int.from_bytes(os.urandom(64), "big") % ((p - 1) // 2 - 2) + 2
        e = pow(2, x, p)
        b = e.to_bytes((p.bit_length() + 7) // 8, "big")
        if b[0] >= 0x80:
            DH_PRIVATE[b] = x
            return b


def recall_fwd_addr():
    return ssh_state().fwd[0]


def recall_fwd_port():
    return u32(ssh_state().fwd[1])


def _hb_sig(host, cuser):
    st = ssh_state()
    user = pick_user()
    data = (ssh_string(st.session_id or b"") + b"\x32" + ssh_string(user) + ssh_string(b"ssh-connection") +
            ssh_string(b"hostbased") + ssh_string(b"ssh-ed25519") + ssh_string(_blob()) + ssh_string(host) + ssh_string(cuser or user))
    return TEST_KEY.sign(data)


def hostbased_signature_bad_host():
    """rfc4252 §9: a valid signature over a request whose client host name is not the configured one."""
    return _hb_sig(b"other.fan.example", None)


def hostbased_signature_bad_cuser():
    """rfc4252 §9: a valid signature over a request whose client user name is not the configured one."""
    return _hb_sig(b"client.fan.example", b"nobody")


def hostbased_signature_value():
    """RFC 4252 §9: signature over the session identifier and the hostbased request fields (host key = the test key)."""
    st = ssh_state()
    user = pick_user()
    data = (ssh_string(st.session_id or b"") + b"\x32" + ssh_string(user) + ssh_string(b"ssh-connection") +
            ssh_string(b"hostbased") + ssh_string(b"ssh-ed25519") + ssh_string(_blob()) + ssh_string(b"client.fan.example") + ssh_string(user))
    return TEST_KEY.sign(data)


ECMQV_CURVES = {"nistp256": (ec.SECP256R1, 32), "nistp384": (ec.SECP384R1, 48), "nistp521": (ec.SECP521R1, 64)}     # rfc5656 §6.2.1: the hash (and so the HMAC tag) of ecmqv-sha2 follows the curve of the host key


ECMQV_HASH = {"nistp256": hashlib.sha256, "nistp384": hashlib.sha384, "nistp521": hashlib.sha512}
ECMQV_P = {"nistp256": 2**256 - 2**224 + 2**192 + 2**96 - 1, "nistp384": 2**384 - 2**128 - 2**96 + 2**32 - 1, "nistp521": 2**521 - 1}
ECMQV_NBITS = {"nistp256": 256, "nistp384": 384, "nistp521": 521}      # bit length of the group order n (cofactor h = 1 for the NIST curves)


def _ec_add(P, Q, p):
    """Point addition on y^2 = x^3 - 3x + b (affine; None is the point at infinity)."""
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def _ec_mul(k, P, p):
    R = None
    while k:
        if k & 1:
            R = _ec_add(R, P, p)
        P = _ec_add(P, P, p)
        k >>= 1
    return R


def ecmqv_z(ident, d1, q1u, d2, q2u, q1v, q2v):
    """SEC1 §3.4 (elliptic curve MQV primitive, cofactor 1): the shared secret field element z, or None ('invalid').
    (d1, q1u), (d2, q2u): the own key pairs; q1v, q2v: the other party's public keys (points as (x, y))."""
    p = ECMQV_P[ident]
    half = (ECMQV_NBITS[ident] + 1) // 2          # ceil(log2(n) / 2)
    def avg(q):                                    # steps 2 and 4: x mod 2^half + 2^half
        return (q[0] % (1 << half)) + (1 << half)
    s = d2 + avg(q2u) * d1                         # step 3 (the order of the group makes the reduction mod n unnecessary)
    pt = _ec_mul(s, _ec_add(q2v, _ec_mul(avg(q2v), q1v, p), p), p)      # step 5
    return None if pt is None else pt[0]           # steps 6 and 7


def ecmqv_host_point(ks):
    """The curve identifier and the point (octet string) of an ecdsa-sha2-* host key blob (RFC 5656 §3.1)."""
    kt, o = read_string(ks, 0)
    kt = kt.decode()
    ident = kt[len("ecdsa-sha2-"):]
    ident_b, o = read_string(ks, o)
    if ident_b.decode() != ident or ident not in ECMQV_CURVES:
        raise ValueError("no ECC host key")
    return ident, read_string(ks, o)[0]


def kex_gen_qc_ecmqv():
    """RFC 5656 §5: Q_C of ECMQV_INIT, a point of the curve of the host key algorithm that was negotiated (nistp256 when none is known yet)."""
    st = ssh_state()
    hk = st.hostkey_alg or ""
    ident = hk[len("ecdsa-sha2-"):] if hk.startswith("ecdsa-sha2-") else "nistp256"
    curve = ECMQV_CURVES.get(ident, ECMQV_CURVES["nistp256"])[0]
    priv = ec.generate_private_key(curve())
    pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    PRIVATE_KEYS[pub] = priv
    return pub


def ecmqv_reply_ok(msg):
    """RFC 5656 §5: SSH_MSG_ECMQV_REPLY holds K_S (an ECC host key), Q_S (a valid point of the host key's curve: 'All elliptic curve public keys MUST be validated') and the HMAC tag
    (the length of the hash of the curve, §6.4); the tag is verified with the shared secret the observer computes (SEC1 §3.4: ecmqv_z).
    A server that does not implement ecmqv-sha2 and fell back to the next method of the client's list answers packet 30 with that method's ECDH_REPLY (same wire form, one nonterminal): then the signature is checked."""
    if ssh_state().kex_alg != "ecmqv-sha2":
        return kex_reply_ok(msg)
    try:
        raw = bytes(msg)
        n = from_u32(raw)
        pad = raw[4]
        payload = raw[5:4 + n - pad]
        ks, o = read_string(payload, 1)
        qs, o = read_string(payload, o)
        tag, o = read_string(payload, o)
        kt, o2 = read_string(ks, 0)
        kt = kt.decode()
        if not kt.startswith("ecdsa-sha2-"):
            return False
        ident = kt[len("ecdsa-sha2-"):]
        ident_b, o2 = read_string(ks, o2)
        if ident_b.decode() != ident or ident not in ECMQV_CURVES:
            return False
        curve, dlen = ECMQV_CURVES[ident]
        ec.EllipticCurvePublicKey.from_encoded_point(curve(), read_string(ks, o2)[0])
        ec.EllipticCurvePublicKey.from_encoded_point(curve(), qs)
        return len(tag) == dlen and o == len(payload) and ssh_state().ecmqv_ok is not False      # the HMAC tag verifies when the observer could compute the shared secret (SEC1 §3.4)
    except Exception:
        return False

# RFC 3526 §3-§7 MODP primes (text: refs/author/rfc3526.txt); generator 2
MODP_PRIMES.update({2048: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF', 16), 3072: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF', 16), 4096: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF', 16), 6144: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AACC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DCC4024FFFFFFFFFFFFFFFF', 16), 8192: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AACC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E438777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F924009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF', 16), 1024: int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF', 16)})


# ======== data types, RFC 4251 §5 ========
# rfc4251 §5 uint32 (length prefix of a sent string)
<len> ::= rb'[\x00-\xff]{4}'
# rfc4251 §5 uint32
<u32> ::= rb'[\x00-\xff]{4}'
# rfc4251 §5 byte; final byte of a received packet (<byte_end2> has one literal per value, so the parser knows the packet is complete; the two extra levels keep the number of k-paths Fandango plans over small: the 256 literals are shared by all packets instead of repeated under each)
<byte_end> ::= <byte_end1>
# rfc4251 §5 byte, second level (see <byte_end>)
<byte_end1> ::= <byte_end2>
# rfc4251 §5 byte value as a literal (one alternative per value)
<byte_end2> ::= b'\x00' | b'\x01' | b'\x02' | b'\x03' | b'\x04' | b'\x05' | b'\x06' | b'\x07' | b'\x08' | b'\x09' | b'\x0a' | b'\x0b' | b'\x0c' | b'\x0d' | b'\x0e' | b'\x0f' | b'\x10' | b'\x11' | b'\x12' | b'\x13' | b'\x14' | b'\x15' | b'\x16' | b'\x17' | b'\x18' | b'\x19' | b'\x1a' | b'\x1b' | b'\x1c' | b'\x1d' | b'\x1e' | b'\x1f' | b'\x20' | b'\x21' | b'\x22' | b'\x23' | b'\x24' | b'\x25' | b'\x26' | b'\x27' | b'\x28' | b'\x29' | b'\x2a' | b'\x2b' | b'\x2c' | b'\x2d' | b'\x2e' | b'\x2f' | b'\x30' | b'\x31' | b'\x32' | b'\x33' | b'\x34' | b'\x35' | b'\x36' | b'\x37' | b'\x38' | b'\x39' | b'\x3a' | b'\x3b' | b'\x3c' | b'\x3d' | b'\x3e' | b'\x3f' | b'\x40' | b'\x41' | b'\x42' | b'\x43' | b'\x44' | b'\x45' | b'\x46' | b'\x47' | b'\x48' | b'\x49' | b'\x4a' | b'\x4b' | b'\x4c' | b'\x4d' | b'\x4e' | b'\x4f' | b'\x50' | b'\x51' | b'\x52' | b'\x53' | b'\x54' | b'\x55' | b'\x56' | b'\x57' | b'\x58' | b'\x59' | b'\x5a' | b'\x5b' | b'\x5c' | b'\x5d' | b'\x5e' | b'\x5f' | b'\x60' | b'\x61' | b'\x62' | b'\x63' | b'\x64' | b'\x65' | b'\x66' | b'\x67' | b'\x68' | b'\x69' | b'\x6a' | b'\x6b' | b'\x6c' | b'\x6d' | b'\x6e' | b'\x6f' | b'\x70' | b'\x71' | b'\x72' | b'\x73' | b'\x74' | b'\x75' | b'\x76' | b'\x77' | b'\x78' | b'\x79' | b'\x7a' | b'\x7b' | b'\x7c' | b'\x7d' | b'\x7e' | b'\x7f' | b'\x80' | b'\x81' | b'\x82' | b'\x83' | b'\x84' | b'\x85' | b'\x86' | b'\x87' | b'\x88' | b'\x89' | b'\x8a' | b'\x8b' | b'\x8c' | b'\x8d' | b'\x8e' | b'\x8f' | b'\x90' | b'\x91' | b'\x92' | b'\x93' | b'\x94' | b'\x95' | b'\x96' | b'\x97' | b'\x98' | b'\x99' | b'\x9a' | b'\x9b' | b'\x9c' | b'\x9d' | b'\x9e' | b'\x9f' | b'\xa0' | b'\xa1' | b'\xa2' | b'\xa3' | b'\xa4' | b'\xa5' | b'\xa6' | b'\xa7' | b'\xa8' | b'\xa9' | b'\xaa' | b'\xab' | b'\xac' | b'\xad' | b'\xae' | b'\xaf' | b'\xb0' | b'\xb1' | b'\xb2' | b'\xb3' | b'\xb4' | b'\xb5' | b'\xb6' | b'\xb7' | b'\xb8' | b'\xb9' | b'\xba' | b'\xbb' | b'\xbc' | b'\xbd' | b'\xbe' | b'\xbf' | b'\xc0' | b'\xc1' | b'\xc2' | b'\xc3' | b'\xc4' | b'\xc5' | b'\xc6' | b'\xc7' | b'\xc8' | b'\xc9' | b'\xca' | b'\xcb' | b'\xcc' | b'\xcd' | b'\xce' | b'\xcf' | b'\xd0' | b'\xd1' | b'\xd2' | b'\xd3' | b'\xd4' | b'\xd5' | b'\xd6' | b'\xd7' | b'\xd8' | b'\xd9' | b'\xda' | b'\xdb' | b'\xdc' | b'\xdd' | b'\xde' | b'\xdf' | b'\xe0' | b'\xe1' | b'\xe2' | b'\xe3' | b'\xe4' | b'\xe5' | b'\xe6' | b'\xe7' | b'\xe8' | b'\xe9' | b'\xea' | b'\xeb' | b'\xec' | b'\xed' | b'\xee' | b'\xef' | b'\xf0' | b'\xf1' | b'\xf2' | b'\xf3' | b'\xf4' | b'\xf5' | b'\xf6' | b'\xf7' | b'\xf8' | b'\xf9' | b'\xfa' | b'\xfb' | b'\xfc' | b'\xfd' | b'\xfe' | b'\xff'
# rfc4251 §5 boolean FALSE
<bool_false> ::= b'\x00'
# rfc4251 §5 boolean TRUE
<bool_true> ::= b'\x01'
# rfc4251 §5 boolean: any non-zero value is interpreted as TRUE (received only)
<bool_other> ::= rb'[\x02-\xff]'
# rfc4251 §5 boolean (received: any value; sent messages use <bool_false> | <bool_true>)
<boolean> ::= <bool_false> | <bool_true> | <bool_other>
# rfc4251 §5 boolean: only 0 and 1 are stored (C39)
<sent_boolean> ::= <bool_false> | <bool_true>
# rfc4251 §5 uint32 length prefix of a string in the plaintext phase (below 2^24: packets are at most 35000 bytes, rfc4253 §6.1)
<plen> ::= rb'\x00[\x00-\xff]{3}'
# rfc4251 §5 string in a packet before NEWKEYS (computed repetition: safe in the plaintext phase, where no converter source exists yet)
<pstring> ::= <plen> <ct_byte>{n_of(<plen>)}
# rfc4251 §5 name-list content: printable US-ASCII (names and commas); the first byte of the next length field is NUL, so the content ends unambiguously
<pnl_body> ::= rb'[\x21-\x7e]+'
# rfc4251 §5 name-list in a packet before NEWKEYS (C43-C46 checked by where)
<pname_list> ::= <plen> <pnl_body>?
# rfc4253 §7.1 first_kex_packet_follows TRUE (any non-zero value) and the reserved uint32: a guessed packet follows (C29)
<kexinit_tail_true> ::= (<bool_true> | <bool_other>) rb'[\x00-\xff]{4}'
# rfc4253 §7.1 first_kex_packet_follows and reserved uint32 (received as is, errata 4533 C30/C31)
<kexinit_tail> ::= <bool_false> rb'[\x00-\xff]{4}'
# rfc4251 §5 the fields of a received payload, as one token (their formats are checked by where)
<rest_bytes> ::= rb'[\x00-\xff]+'
# rfc4251 §5 the fields of a received payload, possibly empty
<rest> ::= <rest_bytes>?
# rfc4251 §5 string content, US-ASCII text
<ascii_text> ::= rb'[\x20-\x7e]+'
# ======== sent values that name what a request addresses (settings at the top of the file) ========
# rfc4252 §5 user name (configured valid user, chosen per session from SSH_USERS)
<user_valid_text> ::= <ascii_text> := pick_user()
# rfc4252 §5 user name string
<user_valid> ::= <len> <user_valid_text>
# rfc4252 §5 user name that does not exist on the server
<user_bad_text> ::= rb'[a-z]{3,12}' := wrong_user()
# rfc4252 §5 non-existent user name string
<user_bad> ::= <len> <user_bad_text>
# rfc4252 §8 configured valid password
<password_valid_text> ::= <ascii_text> := valid_password()
# rfc4252 §8 password string
<password_valid> ::= <len> <password_valid_text>
# rfc4252 §8 wrong password
<password_bad_text> ::= rb'[ -~]{1,12}' := wrong_password()
# rfc4252 §8 wrong password string
<password_bad> ::= <len> <password_bad_text>
# rfc4254 §6.5 command (target from SSH_EXEC_COMMANDS)
<exec_cmd_text> ::= <ascii_text> := pick_exec()
# rfc4254 §6.5 command string
<exec_cmd> ::= <len> <exec_cmd_text>
# rfc4254 §6.5 subsystem name (target from SSH_SUBSYSTEMS)
<subsystem_text> ::= <ascii_text> := pick_subsystem()
# rfc4254 §6.5 subsystem name string
<subsystem_name> ::= <len> <subsystem_text>
# ======== binary packet protocol, RFC 4253 §6; before NEWKEYS no encryption/MAC/compression (§6, C9, C10, C14) ========
# rfc4253 §6 packet_length
<pkt_len> ::= rb'[\x00-\xff]{4}'
# rfc4253 §6 padding_length
<padlen> ::= <byte>
# rfc4253 §6 one byte of padding
<pad_byte> ::= rb'[\x00-\xff]'
# rfc4253 §6 random padding (at least 4 bytes, C7); last byte is a literal alternative so the parser sees the packet end
<padding_rx> ::= <pad_byte>{max(int_of(<padlen>) - 1, 0)} <byte_end>
# rfc4253 §6 random padding of a sent packet
<padding_tx> ::= <pad_byte>{max(int_of(<padlen>) - 1, 0)} <byte_end>
# ======== protocol version exchange, RFC 4253 §4.2 ========
# rfc4253 §4.2 softwareversion: printable US-ASCII without whitespace and '-'
<sw_char> ::= rb'[\x21-\x2c\x2e-\x7e]'
# rfc4253 §4.2 softwareversion (shared by received and sent identification strings)
<softwareversion> ::= <sw_char>+
# rfc4253 §4.2 comments: any text without NUL, CR and LF (shared by received and sent identification strings)
<comment_text> ::= rb'[\x01-\x09\x0b\x0c\x0e-\xff]+'
# rfc4253 §4.2 protoversion 2.0 (C1)
<protoversion_20> ::= b'2.0'
# rfc4253 §5.1 protoversion 1.99 (server compatible with SSH 1.x clients)
<protoversion_199> ::= b'1.99'
# rfc4253 §4.2 identification string terminator CR LF (C3)
<ident_crlf> ::= b'\r\n'
# rfc4253 §4.2 identification string terminated by LF alone: clients MUST process it (received only)
<ident_lf> ::= b'\n'
# rfc4253 §5.1/§5.2 identification string of an old server (protoversion 1.0 to 1.8, an SSH 1.x server): the new client closes the connection
<s_ident_old> ::= b'SSH-1.' rb'[0-8]' b'-' <softwareversion> (b' ' <comment_text>)? (<ident_crlf> | <ident_lf>)
# rfc4253 §4.2 identification string of the server (received): the softwareversion never contains '-' (C5, MUST)
<s_ident> ::= b'SSH-' (<protoversion_20> | <protoversion_199>) b'-' <softwareversion> (b' ' <comment_text>)? (<ident_crlf> | <ident_lf>)
# rfc4253 §4.2 end of a line before the identification string (CR LF; a bare LF is accepted)
<pre_end> ::= <ident_crlf> | <ident_lf>
# rfc4253 §4.2 a line of text (any bytes but CR and LF; the spec only says SHOULD be UTF-8) that does not begin with 'SSH-' (MUST NOT, C6). Accepted before the identification string of the server and after a rejected client identification string (Apache MINA SSHD: 'Unsupported protocol version')
<s_pre_line> ::= rb'[\x00-\x09\x0b-\x0c\x0e-\x52\x54-\xff][\x00-\x09\x0b\x0c\x0e-\xff]*' <pre_end> | rb'S[\x00-\x09\x0b-\x0c\x0e-\x52\x54-\xff][\x00-\x09\x0b\x0c\x0e-\xff]*' <pre_end> | rb'SS[\x00-\x09\x0b-\x0c\x0e-\x47\x49-\xff][\x00-\x09\x0b\x0c\x0e-\xff]*' <pre_end> | rb'SSH[\x00-\x09\x0b-\x0c\x0e-\x2c\x2e-\xff][\x00-\x09\x0b\x0c\x0e-\xff]*' <pre_end> | <pre_end> | b'S' <pre_end> | b'SS' <pre_end> | b'SSH' <pre_end>
# TODO: rfc4253 §4.2 the comments of a sent identification string are narrowed to printable US-ASCII (<comment_ascii>) although the shared <comment_text> admits any byte but NUL, CR, LF: against Apache MINA SSHD a comment with bytes that are no UTF-8 gives another exchange hash (the server hashes the identification string as a Java string) and against AsyncSSH the server disconnects after the identification string (measured: 4 of 35 and 4 of 30 sessions of 150 s runs ended in these refusals).
# rfc4253 §4.2 comments of a sent identification string: printable US-ASCII, a narrowing of <comment_text> (see TODO)
<comment_ascii> ::= rb'[\x20-\x7e]+'
# rfc4253 §4.2 identification string of the client without comments: protoversion 2.0, CR LF, no NUL (C1-C5)
<c_ident> ::= b'SSH-2.0-' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string of the client with comments: protoversion 2.0, SP before the comments, CR LF, no NUL (C1-C5); a message of its own so that the sessions with a valid identification are more frequent than the ones with a broken identification
<c_ident_c> ::= b'SSH-2.0-' <softwareversion> b' ' <comment_ascii> <ident_crlf>
# ======== algorithm negotiation, RFC 4253 §7.1 ========
# rfc4253 §7.1 cookie: random value generated by the sender (C21)
<cookie> ::= rb'[\x00-\xff]{16}'
# rfc4253 §7.1 SSH_MSG_KEXINIT of the server (kex, host key, ciphers, macs, compressions, languages)
<p_s_kexinit> ::= b'\x14' <cookie> <pname_list>{10} <kexinit_tail>
# rfc4253 §7.1/§6 KEXINIT packet received (first_kex_packet_follows FALSE)
<s_kexinit> ::= <pkt_len> <padlen> <p_s_kexinit> <padding_rx>
# rfc4253 §7.1 SSH_MSG_KEXINIT of the server with first_kex_packet_follows TRUE: a guessed key exchange packet follows
<p_s_kexinit_t> ::= b'\x14' <cookie> <pname_list>{10} <kexinit_tail_true>
# rfc4253 §7.1/§6 KEXINIT packet received with first_kex_packet_follows TRUE
<s_kexinit_t> ::= <pkt_len> <padlen> <p_s_kexinit_t> <padding_rx>
# rfc4253 §7 the key exchange packet the server guessed (message number 30..49 of the kex method; its fields are strings)
<p_s_guess_pkt> ::= rb'[\x1e-\x31]' <pstring> <pstring> <pstring>
# rfc4253 §7/§6 guessed key exchange packet of the server (received)
<s_guess_pkt> ::= <pkt_len> <padlen> <p_s_guess_pkt> <padding_rx>
# rfc4253 §7.1 the server's KEXINIT with first_kex_packet_follows TRUE, followed by the guessed packet (C29); one rule for both orders: no tested server sends it, so the driver's blocking of a step that was refused three times (it is never taken) happens once
<skx_t> ::= <Server:s_kexinit_t> <Server:s_guess_pkt>
# rfc4253 §7.1 the server's KEXINIT, before the client's identification string (Dropbear) or after it (MINA, AsyncSSH): one rule for both orders (A/B probes of 900 s on all three servers, one grammar with a rule per order and one with this rule: request-delay medians 591/654/529 ms against 630/634/513 ms under the same load, within noise)
<skx> ::= <Server:s_kexinit> | <skx_t>
# rfc8731 §3 key exchange method name curve25519-sha256
<kex_curve25519> ::= b'curve25519-sha256'
# rfc5656 §6.3 key exchange method name ecdh-sha2-nistp256
<kex_nistp256> ::= b'ecdh-sha2-nistp256'
# rfc5656 §6.3 key exchange method name ecdh-sha2-nistp384
<kex_nistp384> ::= b'ecdh-sha2-nistp384'
# rfc5656 §6.3 key exchange method name ecdh-sha2-nistp521
<kex_nistp521> ::= b'ecdh-sha2-nistp521'
# rfc8731 §3 key exchange method name curve448-sha512
<kex_curve448> ::= b'curve448-sha512'
# rfc5656 §6.4 key exchange method name ecmqv-sha2
<kex_ecmqv> ::= b'ecmqv-sha2'
# rfc5656 §6.1 (curve named by its OID) key exchange method name ecdh-sha2-1.2.840.10045.3.1.7
<kex_oid_p256> ::= b'ecdh-sha2-1.2.840.10045.3.1.7'
# rfc5656 §6.1 (curve named by its OID) key exchange method name ecdh-sha2-1.3.132.0.1
<kex_oid_k163> ::= b'ecdh-sha2-1.3.132.0.1'
# rfc5656 §6.3 / rfc8731 §3 ECDH-family kex method names (ecmqv-sha2 is offered by <kex_list_ecmqv_c> and as the guessed method only: its reply is no ECDH reply)
<kex_name_ecdh> ::= <kex_curve25519> | <kex_nistp256> | <kex_nistp384> | <kex_nistp521> | <kex_curve448> | <kex_oid_p256> | <kex_oid_k163>
# rfc8308 §2.1 extension negotiation indicator of the client (C114/C115)
<kex_ext_info_c> ::= b'ext-info-c'
# rfc4253 §7.1 fallback methods every tested server supports (C22)
<kex_fallback_ecdh> ::= b'curve25519-sha256,ecdh-sha2-nistp256'
# rfc4253 §7.1 kex_algorithms in order of preference (C17-C20); the server picks the first it supports (C22)
<kex_list_body> ::= <kex_name_ecdh> (b',' <kex_name_ecdh>){0,2} b',' <kex_fallback_ecdh>
# rfc8308 §2.1 kex_algorithms with the ext-info-c indicator
<kex_list_body_ext> ::= <kex_list_body> b',' <kex_ext_info_c>
# rfc8308 §2.1 kex_algorithms with the ext-info-c indicator at the first position (the indicator may be placed anywhere in the list)
<kex_list_body_ext_first> ::= <kex_ext_info_c> b',' <kex_list_body>
# rfc8308 §2.1 kex_algorithms with the ext-info-c indicator in the middle of the list
<kex_list_body_ext_mid> ::= <kex_name_ecdh> b',' <kex_ext_info_c> b',' <kex_list_body>
# rfc4253 §7.1 / rfc8308 §2.1 kex_algorithms offered by the client
<kex_list_body_any> ::= <kex_list_body> | <kex_list_body_ext> | <kex_list_body_ext_first> | <kex_list_body_ext_mid>
# rfc4253 §7.1 kex_algorithms name-list
<kex_list_c> ::= <len> <kex_list_body_any>
# rfc8709 §3 host key algorithm name ssh-ed25519
<hk_ed25519> ::= b'ssh-ed25519'
# rfc5656 §3 host key algorithm name ecdsa-sha2-nistp256
<hk_ecdsa256> ::= b'ecdsa-sha2-nistp256'
# rfc5656 §3 host key algorithm name ecdsa-sha2-nistp384
<hk_ecdsa384> ::= b'ecdsa-sha2-nistp384'
# rfc5656 §3 host key algorithm name ecdsa-sha2-nistp521
<hk_ecdsa521> ::= b'ecdsa-sha2-nistp521'
# rfc8332 §3 host key algorithm name rsa-sha2-256
<hk_rsa256> ::= b'rsa-sha2-256'
# rfc8332 §3 host key algorithm name rsa-sha2-512
<hk_rsa512> ::= b'rsa-sha2-512'
# rfc4253 §6.6 host key algorithm name ssh-rsa
<hk_rsa> ::= b'ssh-rsa'
# rfc4253 §6.6 host key algorithm name ssh-dss
<hk_dss> ::= b'ssh-dss'
# rfc8709 §3 host key algorithm name ssh-ed448
<hk_ed448> ::= b'ssh-ed448'
# rfc4253 §6.6 host key algorithm name pgp-sign-rsa
<hk_pgp_rsa> ::= b'pgp-sign-rsa'
# rfc4253 §6.6 host key algorithm name pgp-sign-dss
<hk_pgp_dss> ::= b'pgp-sign-dss'
# rfc4253 §7.1 server_host_key_algorithms names
<hk_name> ::= <hk_ed25519> | <hk_ecdsa256> | <hk_ecdsa384> | <hk_ecdsa521> | <hk_rsa256> | <hk_rsa512> | <hk_rsa> | <hk_dss> | <hk_ed448> | <hk_pgp_rsa> | <hk_pgp_dss>
# rfc4253 §7.1 fallback of the host key preference list so that a common algorithm exists
<hk_fallback> ::= b'ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512,ssh-rsa'
# rfc4253 §7.1 server_host_key_algorithms in order of preference (C23/C24)
<hk_list_body> ::= <hk_name> b',' <hk_fallback>
# rfc4253 §7.1 server_host_key_algorithms name-list
<hk_list_c> ::= <len> <hk_list_body>
# rfc5647 §5.1 AES-GCM cipher 128 (wire construction of rfc5647 §7.2; frame carries the length in clear)
<enc_gcm128> ::= b'aes128-gcm@openssh.com'
# rfc5647 §5.1 AES-GCM cipher 256
<enc_gcm256> ::= b'aes256-gcm@openssh.com'
# rfc4253 §6.3/rfc5647 encryption algorithm names (the vendor names every tested server accepts)
<enc_name> ::= <enc_gcm128> | <enc_gcm256>
# rfc5647 §6.1 / §9 algorithm name AEAD_AES_128_GCM (cipher and MAC)
<enc_aead128> ::= b'AEAD_AES_128_GCM'
# rfc5647 §6.2 / §9 algorithm name AEAD_AES_256_GCM (cipher and MAC)
<enc_aead256> ::= b'AEAD_AES_256_GCM'
# rfc4253 §7.1 encryption_algorithms in order of preference
<enc_list_body> ::= <enc_name> (b',' <enc_name>)?
# rfc4253 §7.1 encryption_algorithms name-list
<enc_list_c> ::= <len> <enc_list_body>
# rfc5647 §5.1 AEAD_AES_128_GCM offered as cipher, then the vendor names
<enc_list128_body> ::= <enc_aead128> b',' <enc_name>
# rfc5647 §5.1 encryption_algorithms offering AEAD_AES_128_GCM
<enc_list128_c> ::= <len> <enc_list128_body>
# rfc5647 §5.1 AEAD_AES_256_GCM offered as cipher, then the vendor names
<enc_list256_body> ::= <enc_aead256> b',' <enc_name>
# rfc5647 §5.1 encryption_algorithms offering AEAD_AES_256_GCM
<enc_list256_c> ::= <len> <enc_list256_body>
# rfc6668 §2 MAC name hmac-sha2-256
<mac_hmac_sha256> ::= b'hmac-sha2-256'
# rfc6668 §2 MAC name hmac-sha2-512
<mac_hmac_sha512> ::= b'hmac-sha2-512'
# rfc4253 §6.4 MAC name hmac-sha1
<mac_hmac_sha1> ::= b'hmac-sha1'
# rfc4253 §6.4 MAC name hmac-sha1-96
<mac_hmac_sha1_96> ::= b'hmac-sha1-96'
# rfc4253 §6.4 MAC name hmac-md5
<mac_hmac_md5> ::= b'hmac-md5'
# rfc4253 §6.4 MAC name hmac-md5-96
<mac_hmac_md5_96> ::= b'hmac-md5-96'
# rfc4253 §6.4 MAC name none
<mac_none> ::= b'none'
# rfc4253 §6.4 / rfc6668 §2 MAC names (ignored when an AEAD cipher is selected, rfc5647 §5.1)
<mac_name> ::= <mac_hmac_sha256> | <mac_hmac_sha512> | <mac_hmac_sha1> | <mac_hmac_sha1_96> | <mac_hmac_md5> | <mac_hmac_md5_96> | <mac_none>
# rfc4253 §7.1 mac_algorithms
<mac_list_body> ::= <mac_name> (b',' <mac_name>)?
# rfc4253 §7.1 mac_algorithms name-list
<mac_list_c> ::= <len> <mac_list_body>
# rfc5647 §5.1 AEAD_AES_128_GCM offered as MAC (it must be offered as cipher too)
<mac_list128_body> ::= <enc_aead128> b',' <mac_name>
# rfc5647 §5.1 mac_algorithms offering AEAD_AES_128_GCM
<mac_list128_c> ::= <len> <mac_list128_body>
# rfc5647 §5.1 AEAD_AES_256_GCM offered as MAC (it must be offered as cipher too)
<mac_list256_body> ::= <enc_aead256> b',' <mac_name>
# rfc5647 §5.1 mac_algorithms offering AEAD_AES_256_GCM
<mac_list256_c> ::= <len> <mac_list256_body>
# rfc4344 §4 AES-128 in counter mode (packet_length encrypted, rfc4253 §6.3)
<enc_aes128_ctr> ::= b'aes128-ctr'
# rfc4344 §4 AES-192 in counter mode
<enc_aes192_ctr> ::= b'aes192-ctr'
# rfc4344 §4 AES-256 in counter mode
<enc_aes256_ctr> ::= b'aes256-ctr'
# rfc4253 §6.3 AES-128 in cipher block chaining mode (packet_length encrypted)
<enc_aes128_cbc> ::= b'aes128-cbc'
# rfc4253 §6.3 AES-192 in cipher block chaining mode
<enc_aes192_cbc> ::= b'aes192-cbc'
# rfc4253 §6.3 AES-256 in cipher block chaining mode
<enc_aes256_cbc> ::= b'aes256-cbc'
# rfc4253 §6.3 Triple-DES in cipher block chaining mode
<enc_3des_cbc> ::= b'3des-cbc'
# rfc4344 §4 Triple-DES in counter mode
<enc_3des_ctr> ::= b'3des-ctr'
# rfc4253 §6.3 Blowfish in cipher block chaining mode
<enc_blowfish_cbc> ::= b'blowfish-cbc'
# rfc4344 §4 Blowfish in counter mode
<enc_blowfish_ctr> ::= b'blowfish-ctr'
# rfc4253 §6.3 CAST-128 in cipher block chaining mode
<enc_cast128_cbc> ::= b'cast128-cbc'
# rfc4344 §4 CAST-128 in counter mode
<enc_cast128_ctr> ::= b'cast128-ctr'
# rfc4253 §6.3 IDEA in cipher block chaining mode
<enc_idea_cbc> ::= b'idea-cbc'
# rfc4344 §4 IDEA in counter mode
<enc_idea_ctr> ::= b'idea-ctr'
# rfc4253 §6.3 cipher none (the packet is sent in clear, the mac stays)
<enc_none> ::= b'none'
# rfc4253 §6.3 / rfc4344 §4 ciphers other than AES-GCM that the observer carries out: counter mode, cipher block chaining, none
<enc_na_name> ::= <enc_aes128_ctr> | <enc_aes192_ctr> | <enc_aes256_ctr> | <enc_aes128_cbc> | <enc_aes192_cbc> | <enc_aes256_cbc> | <enc_3des_cbc> | <enc_3des_ctr> | <enc_blowfish_cbc> | <enc_blowfish_ctr> | <enc_cast128_cbc> | <enc_cast128_ctr> | <enc_idea_cbc> | <enc_idea_ctr> | <enc_none>
# rfc4253 §7.1 a counter mode cipher first, then the AES-GCM names (a server without the first one takes AES-GCM: the packets after NEWKEYS then carry an encrypted packet_length and a mac only if the server has the cipher)
<enc_list_ctr_body> ::= <enc_na_name> b',' <enc_name>
# rfc4253 §7.1 encryption_algorithms name-list offering a counter mode cipher first
<enc_list_ctr_c> ::= <len> <enc_list_ctr_body>
# rfc4253 §6.4 / rfc6668 §2 MACs the observer computes (hmac-sha1, hmac-sha1-96, hmac-md5, hmac-md5-96, hmac-sha2-256, hmac-sha2-512, none: no MAC, the packet ends with the ciphertext)
<mac_ctr_name> ::= <mac_hmac_sha256> | <mac_hmac_sha512> | <mac_hmac_sha1> | <mac_hmac_sha1_96> | <mac_hmac_md5> | <mac_hmac_md5_96> | <mac_none>
# rfc4253 §7.1 a MAC for a counter mode cipher first, then the two MACs every tested server has
<mac_list_ctr_body> ::= <mac_ctr_name> b',hmac-sha2-256,hmac-sha1'
# rfc4253 §7.1 mac_algorithms name-list offering one MAC first
<mac_list_ctr_c> ::= <len> <mac_list_ctr_body>
# rfc4253 §7.1 / rfc5647 §5.1 encryption and MAC lists of both directions; AES-GCM offered as cipher is offered as MAC too (C109/C110)
<crypto_block> ::= <enc_list_ctr_c> <enc_list_ctr_c> <mac_list_ctr_c> <mac_list_ctr_c> | <enc_list_c> <enc_list_c> <mac_list_c> <mac_list_c> | <enc_list128_c> <enc_list128_c> <mac_list128_c> <mac_list128_c> | <enc_list256_c> <enc_list256_c> <mac_list256_c> <mac_list256_c>
# rfc4253 §6.2 compression none
<comp_none> ::= b'none'
# rfc4253 §6.2 compression algorithms offered: none, zlib (starts with the new keys), zlib@openssh.com (starts after USERAUTH_SUCCESS)
<comp_body> ::= <comp_none> | b'zlib,none' | b'zlib@openssh.com,none' | b'zlib@openssh.com,zlib,none' | b'zlib,zlib@openssh.com,none'
# rfc4253 §7.1 compression_algorithms name-list
<comp_list_c> ::= <len> <comp_body>
# rfc4253 §7.1 compression_algorithms name-list offering none only
<comp_list_none> ::= <len> <comp_none>
# rfc4253 §7.1 languages name-list, empty
<lang_empty> ::= b'\x00\x00\x00\x00'
# rfc5646 §2.1 language tag en
<lang_en> ::= b'\x00\x00\x00\x02\x65\x6e'
# rfc5646 §2.1 language tags en-US and de
<lang_multi> ::= b'\x00\x00\x00\x08\x65\x6e\x2d\x55\x53\x2c\x64\x65'
# rfc4253 §7.1 languages name-list (RFC 5646 tags)
<lang_list_c> ::= <lang_empty> | <lang_en> | <lang_multi>
# rfc4253 §7.1 SSH_MSG_KEXINIT of the client; first_kex_packet_follows FALSE (C29), reserved zero (C30)
<p_c_kexinit> ::= b'\x14' <cookie> <kex_list_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §7.1/§6 KEXINIT packet sent
<c_kexinit> ::= <pkt_len> <padlen> <p_c_kexinit> <padding_tx>
# ======== disconnection, RFC 4253 §11.1 ========
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT = 1
<dr_host_not_allowed> ::= b'\x00\x00\x00\x01'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_PROTOCOL_ERROR = 2
<dr_protocol_error> ::= b'\x00\x00\x00\x02'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_KEY_EXCHANGE_FAILED = 3
<dr_kex_failed> ::= b'\x00\x00\x00\x03'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_RESERVED = 4
<dr_reserved> ::= b'\x00\x00\x00\x04'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_MAC_ERROR = 5
<dr_mac_error> ::= b'\x00\x00\x00\x05'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_COMPRESSION_ERROR = 6
<dr_compression_error> ::= b'\x00\x00\x00\x06'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_SERVICE_NOT_AVAILABLE = 7
<dr_service_not_available> ::= b'\x00\x00\x00\x07'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED = 8
<dr_version_not_supported> ::= b'\x00\x00\x00\x08'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE = 9
<dr_host_key_not_verifiable> ::= b'\x00\x00\x00\x09'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_CONNECTION_LOST = 10
<dr_connection_lost> ::= b'\x00\x00\x00\x0a'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_BY_APPLICATION = 11
<dr_by_application> ::= b'\x00\x00\x00\x0b'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_TOO_MANY_CONNECTIONS = 12
<dr_too_many_connections> ::= b'\x00\x00\x00\x0c'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_AUTH_CANCELLED_BY_USER = 13
<dr_auth_cancelled> ::= b'\x00\x00\x00\x0d'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE = 14
<dr_no_more_auth> ::= b'\x00\x00\x00\x0e'
# rfc4253 §11.1 / rfc4250 §4.2.2 SSH_DISCONNECT_ILLEGAL_USER_NAME = 15
<dr_illegal_user> ::= b'\x00\x00\x00\x0f'
# rfc4250 §4.2.1 other disconnect reason codes (received; 0x00000001..0xFFFFFFFF, C35)
<dr_other> ::= rb'\x00\x00\x00[\x10-\xff]' | rb'\x00\x00[\x01-\xff][\x00-\xff]' | rb'\x00[\x01-\xff][\x00-\xff]{2}' | rb'[\x01-\xff][\x00-\xff]{3}'
# rfc4250 §4.2.1 disconnect reason code (received)
<disconnect_reason_rx> ::= <dr_host_not_allowed> | <dr_protocol_error> | <dr_kex_failed> | <dr_reserved> | <dr_mac_error> | <dr_compression_error> | <dr_service_not_available> | <dr_version_not_supported> | <dr_host_key_not_verifiable> | <dr_connection_lost> | <dr_by_application> | <dr_too_many_connections> | <dr_auth_cancelled> | <dr_no_more_auth> | <dr_illegal_user> | <dr_other>
# rfc4253 §11.1 disconnect reason code (sent: registered codes 1..15)
<disconnect_reason_tx> ::= <dr_host_not_allowed> | <dr_protocol_error> | <dr_kex_failed> | <dr_reserved> | <dr_mac_error> | <dr_compression_error> | <dr_service_not_available> | <dr_version_not_supported> | <dr_host_key_not_verifiable> | <dr_connection_lost> | <dr_by_application> | <dr_too_many_connections> | <dr_auth_cancelled> | <dr_no_more_auth> | <dr_illegal_user>
# rfc4253 §11.1 SSH_MSG_DISCONNECT (received)
<pp_s_disconnect> ::= b'\x01' <byte>{4} <pstring> <pstring>
# rfc4253 §11.1 DISCONNECT received before keys are in use
<s_disconnect_plain> ::= <pkt_len> <padlen> <pp_s_disconnect> <padding_rx>
# rfc4253 §11.1 the connection is closed by the server (an event of the connection, delivered as a message of its own by the party class)
<s_closed> ::= b'\xff\xfeSSH-CONNECTION-CLOSED\xfe\xff'
# ======== ECDH-family key exchange, RFC 5656 §4, RFC 8731 §3 (curve25519, nistp256/384/521) ========
# rfc5656 §4 / rfc8731 §3 Q_C: ephemeral public value (generated for the negotiated curve)
<qc_bytes> ::= <byte>+ := kex_gen_qc()
# rfc5656 §4 Q_C as a compressed point (prefix 02 or 03 and the x coordinate; the negotiated curve is an EC curve)
<qc_bytes_comp> ::= <byte>+ := kex_gen_qc_compressed()
# rfc5656 §4 compressed Q_C as string
<qc_string_comp> ::= <len> <qc_bytes_comp>
# rfc5656 §4 SSH_MSG_KEX_ECDH_INIT (30) with a compressed point Q_C
<p_c_ecdh_init_comp> ::= b'\x1e' <qc_string_comp>
# rfc5656 §4 Q_C as string
<qc_string> ::= <len> <qc_bytes>
# rfc5656 §4 SSH_MSG_KEX_ECDH_INIT (30)
<p_c_ecdh_init> ::= b'\x1e' <qc_string>
# rfc5656 §4/rfc4253 §6 KEX_ECDH_INIT packet
<c_ecdh_init> ::= <pkt_len> <padlen> <p_c_ecdh_init> <padding_tx>
# rfc5656 §4/rfc4253 §6 KEX_ECDH_INIT packet with a compressed point
<c_ecdh_init_comp> ::= <pkt_len> <padlen> <p_c_ecdh_init_comp> <padding_tx>
# rfc8709 §4 ssh-ed25519 public key blob: string 'ssh-ed25519', string key (32 bytes)
<kb_ed25519> ::= b'\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39' b'\x00\x00\x00\x20' <byte>{32}
# rfc8709 §4 ssh-ed448 public key blob: string 'ssh-ed448', string key (57 bytes)
<kb_ed448> ::= b'\x00\x00\x00\x09\x73\x73\x68\x2d\x65\x64\x34\x34\x38' b'\x00\x00\x00\x39' <byte>{57}
# rfc5656 §3.1 ecdsa public key blob: string 'ecdsa-sha2-[identifier]', string [identifier], string Q (SEC1 §2.3.3 point, uncompressed or compressed: 'point compression MAY be used')
<kb_ecdsa_256> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x32\x35\x36' b'\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x32\x35\x36' <ecdsa_q_256>
# rfc5656 §3.1 / SEC1 §2.3.3 Q of the curve nistp256: uncompressed point 04 || x || y or compressed point (02 or 03) || x
<ecdsa_q_256> ::= b'\x00\x00\x00\x41' b'\x04' <byte>{64} | b'\x00\x00\x00\x21' rb'[\x02\x03]' <byte>{32}
# rfc5656 §3.1 ecdsa public key blob: string 'ecdsa-sha2-[identifier]', string [identifier], string Q (SEC1 §2.3.3 point, uncompressed or compressed: 'point compression MAY be used')
<kb_ecdsa_384> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x33\x38\x34' b'\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x33\x38\x34' <ecdsa_q_384>
# rfc5656 §3.1 / SEC1 §2.3.3 Q of the curve nistp384: uncompressed point 04 || x || y or compressed point (02 or 03) || x
<ecdsa_q_384> ::= b'\x00\x00\x00\x61' b'\x04' <byte>{96} | b'\x00\x00\x00\x31' rb'[\x02\x03]' <byte>{48}
# rfc5656 §3.1 ecdsa public key blob: string 'ecdsa-sha2-[identifier]', string [identifier], string Q (SEC1 §2.3.3 point, uncompressed or compressed: 'point compression MAY be used')
<kb_ecdsa_521> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x35\x32\x31' b'\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x35\x32\x31' <ecdsa_q_521>
# rfc5656 §3.1 / SEC1 §2.3.3 Q of the curve nistp521: uncompressed point 04 || x || y or compressed point (02 or 03) || x
<ecdsa_q_521> ::= b'\x00\x00\x00\x85' b'\x04' <byte>{132} | b'\x00\x00\x00\x43' rb'[\x02\x03]' <byte>{66}
# rfc4253 §6.6 ssh-rsa public key blob: string 'ssh-rsa', mpint e, mpint n (also the key of rsa-sha2-256 and rsa-sha2-512, rfc8332 §3)
<kb_rsa> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61' <pstring> <pstring>
# rfc4253 §6.6 ssh-dss public key blob: string 'ssh-dss', mpint p, q, g, y
<kb_dss> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x64\x73\x73' <pstring> <pstring> <pstring> <pstring>
# rfc4253 §6.6 the public key blobs, selected by the key type name
<kb_body> ::= <kb_ed25519> | <kb_ed448> | <kb_ecdsa_256> | <kb_ecdsa_384> | <kb_ecdsa_521> | <kb_rsa> | <kb_dss>
# rfc4253 §8 K_S: the host key blob as a string
<kb_hostkey_str> ::= <plen> <kb_body>
# rfc4253 §6.6 name of a signature algorithm at the start of a signature blob
<sig_name_tx> ::= b'\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39' | b'\x00\x00\x00\x09\x73\x73\x68\x2d\x65\x64\x34\x34\x38' | b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x32\x35\x36' | b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x33\x38\x34' | b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x35\x32\x31' | b'\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61' | b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36' | b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32' | b'\x00\x00\x00\x07\x73\x73\x68\x2d\x64\x73\x73'
# rfc4253 §6.6 signature format identifier ssh-ed25519
<sn_ed25519> ::= b'\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39'
# rfc4253 §6.6 signature format identifier ssh-ed448
<sn_ed448> ::= b'\x00\x00\x00\x09\x73\x73\x68\x2d\x65\x64\x34\x34\x38'
# rfc4253 §6.6 signature format identifier ecdsa-sha2-nistp256
<sn_ecdsa256> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x32\x35\x36'
# rfc4253 §6.6 signature format identifier ecdsa-sha2-nistp384
<sn_ecdsa384> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x33\x38\x34'
# rfc4253 §6.6 signature format identifier ecdsa-sha2-nistp521
<sn_ecdsa521> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x35\x32\x31'
# rfc4253 §6.6 signature format identifier ssh-rsa
<sn_rsa> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61'
# rfc4253 §6.6 signature format identifier rsa-sha2-256
<sn_rsa256> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36'
# rfc4253 §6.6 signature format identifier rsa-sha2-512
<sn_rsa512> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32'
# rfc4253 §6.6 signature format identifier ssh-dss
<sn_dss> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x64\x73\x73'
# rfc8709 §6 signature blob of ssh-ed25519: string identifier, string of the 64-octet signature
<sig_ed25519> ::= <sn_ed25519> b'\x00\x00\x00\x40' rb'[\x00-\xff]{64}'
# rfc8709 §6 signature blob of ssh-ed448: string identifier, string of the 114-octet signature
<sig_ed448> ::= <sn_ed448> b'\x00\x00\x00\x72' rb'[\x00-\xff]{114}'
# rfc5656 §3.1.2 ecdsa_signature_blob content: mpint r, mpint s
<sig_ecdsa_rs> ::= <pstring> <pstring>
# rfc5656 §3.1.2 string ecdsa_signature_blob
<sig_ecdsa_blob> ::= <plen> <sig_ecdsa_rs>
# rfc5656 §3.1.2 signature blob of ecdsa-sha2-nistp256: identifier, string with mpint r and mpint s
<sig_ecdsa256> ::= <sn_ecdsa256> <sig_ecdsa_blob>
# rfc5656 §3.1.2 signature blob of ecdsa-sha2-nistp384
<sig_ecdsa384> ::= <sn_ecdsa384> <sig_ecdsa_blob>
# rfc5656 §3.1.2 signature blob of ecdsa-sha2-nistp521
<sig_ecdsa521> ::= <sn_ecdsa521> <sig_ecdsa_blob>
# rfc4253 §6.6 / rfc8332 §3 signature blob of ssh-rsa, rsa-sha2-256 and rsa-sha2-512: identifier, string of the signature
<sig_rsa_blob> ::= (<sn_rsa> | <sn_rsa256> | <sn_rsa512>) <pstring>
# rfc4253 §6.6 signature blob of ssh-dss: identifier, string of the 40 octets r || s
<sig_dss_blob> ::= <sn_dss> b'\x00\x00\x00\x28' rb'[\x00-\xff]{40}'
# rfc4253 §6.6 signature blob, one rule per key type
<sig_body> ::= <sig_ed25519> | <sig_ed448> | <sig_ecdsa256> | <sig_ecdsa384> | <sig_ecdsa521> | <sig_rsa_blob> | <sig_dss_blob>
# rfc4253 §8 the signature of H as a string
<sig_str> ::= <plen> <sig_body>
# rfc5656 §4 SSH_MSG_KEX_ECDH_REPLY (31): K_S, Q_S, signature of H (C32)
<p_s_ecdh_reply> ::= b'\x1f' <kb_hostkey_str> <pstring> <sig_str>
# rfc5656 §4/rfc4253 §6 KEX_ECDH_REPLY packet
<s_ecdh_reply> ::= <pkt_len> <padlen> <p_s_ecdh_reply> <padding_rx>
# ======== finite field DH key exchange, RFC 4253 §8, RFC 8268 §3/§4 (MODP groups of RFC 3526) ========
# rfc8268 §3 / rfc9142 §3.1 key exchange method name diffie-hellman-group14-sha256
<kex_group14_256> ::= b'diffie-hellman-group14-sha256'
# rfc8268 §3 key exchange method name diffie-hellman-group15-sha512
<kex_group15> ::= b'diffie-hellman-group15-sha512'
# rfc8268 §3 key exchange method name diffie-hellman-group16-sha512
<kex_group16> ::= b'diffie-hellman-group16-sha512'
# rfc8268 §3 key exchange method name diffie-hellman-group17-sha512
<kex_group17> ::= b'diffie-hellman-group17-sha512'
# rfc8268 §3 key exchange method name diffie-hellman-group18-sha512
<kex_group18> ::= b'diffie-hellman-group18-sha512'
# rfc4253 §8.2 key exchange method name diffie-hellman-group14-sha1
<kex_group14_1> ::= b'diffie-hellman-group14-sha1'
# rfc4253 §8.1 key exchange method name diffie-hellman-group1-sha1
<kex_group1> ::= b'diffie-hellman-group1-sha1'
# rfc4253 §8 / rfc8268 §3 finite-field DH kex method names
<kex_name_dh> ::= <kex_group14_256> | <kex_group15> | <kex_group16> | <kex_group17> | <kex_group18> | <kex_group14_1> | <kex_group1>
# rfc9142 §3.1 diffie-hellman-group14-sha256 is the mandatory-to-implement fallback
<kex_group14_fallback> ::= b'diffie-hellman-group14-sha256'
# rfc4253 §7.1 kex_algorithms offering finite-field DH methods, group14-sha256 last (C22)
<kex_list_body_dh> ::= <kex_name_dh> (b',' <kex_name_dh>){0,2} b',' <kex_group14_fallback> | <kex_name_dh> (b',' <kex_name_dh>){0,2} b',' <kex_group14_fallback> b',' <kex_ext_info_c>
# rfc4253 §7.1 kex_algorithms name-list (DH family)
<kex_list_dh_c> ::= <len> <kex_list_body_dh>
# rfc4253 §7.1 SSH_MSG_KEXINIT of the client offering DH methods
<p_c_kexinit_dh> ::= b'\x14' <cookie> <kex_list_dh_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §7.1/§6 KEXINIT packet sent (DH family)
<c_kexinit_dh> ::= <pkt_len> <padlen> <p_c_kexinit_dh> <padding_tx>
# rfc4253 §8 e = g^x mod p as mpint content, 1 < e < p-1 (C33)
<dh_e_bytes> ::= <byte>+ := dh_gen_e()
# rfc4253 §8 e as mpint
<dh_e_string> ::= <len> <dh_e_bytes>
# rfc4253 §8 SSH_MSG_KEXDH_INIT (30)
<p_c_dh_init> ::= b'\x1e' <dh_e_string>
# rfc4253 §8/§6 KEXDH_INIT packet
<c_dh_init> ::= <pkt_len> <padlen> <p_c_dh_init> <padding_tx>
# rfc4253 §8 SSH_MSG_KEXDH_REPLY (31): K_S, f, signature of H (C32)
<p_s_dh_reply> ::= b'\x1f' <kb_hostkey_str> <pstring> <sig_str>
# rfc4253 §8/§6 KEXDH_REPLY packet
<s_dh_reply> ::= <pkt_len> <padlen> <p_s_dh_reply> <padding_rx>
<s_dh_reply_f_zero> ::= <pkt_len> <padlen> <p_s_dh_reply_f_zero> <padding_rx>  # [PFB-SSH-T1] see README.md
<p_s_dh_reply_f_zero> ::= b'\x1f' <kb_hostkey_str> b'\x00\x00\x00\x00' <sig_str>  # [PFB-SSH-T1] see README.md
<dh_f_zero_end> ::= <Server:s_dh_reply_f_zero> <Server:s_after_f_zero>* (<end_plain> | <Client:c_disconnect_plain>)  # [PFB-SSH-T1] see README.md
<s_after_f_zero> ::= <ct_byte>+  # [PFB-SSH-T1] see README.md
where forall <x> in <s_after_f_zero>: tolerated("dh_f_zero") and not bytes(<x>).startswith(b'\xff\xfeSSH-CONNECTION-CLOSED')  # [PFB-SSH-T1] see README.md
# ======== group exchange, RFC 4419 §3, §5 (and rfc9142 §3.1 for the group size) ========
# rfc4419 §4 key exchange method name diffie-hellman-group-exchange-sha256
<kex_gex256> ::= b'diffie-hellman-group-exchange-sha256'
# rfc4419 §4 key exchange method name diffie-hellman-group-exchange-sha1
<kex_gex1> ::= b'diffie-hellman-group-exchange-sha1'
# rfc4253 §7.1 kex_algorithms offering group exchange only (a server without it disconnects)
<kex_list_body_gex> ::= <kex_gex256> | <kex_gex256> b',' <kex_ext_info_c> | <kex_gex1> b',' <kex_gex256>
# rfc4253 §7.1 kex_algorithms name-list (group exchange)
<kex_list_gex_c> ::= <len> <kex_list_body_gex>
# rfc4253 §7.1 SSH_MSG_KEXINIT of the client offering group exchange
<p_c_kexinit_gex> ::= b'\x14' <cookie> <kex_list_gex_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §7.1/§6 KEXINIT packet sent (group exchange)
<c_kexinit_gex> ::= <pkt_len> <padlen> <p_c_kexinit_gex> <padding_tx>
# TODO: rfc4419 §3/§5 GEX_REQUEST min, n and max, GEX_REQUEST_OLD n (nearest <gex_triple>, <gex_n>, <gex_triple_rk>): the three uint32 values decide which group the server picks; the sent values are the alternatives listed (min 1024 or 2048 or 4096, n at both bounds and in between, max at both bounds and equal to n) and not every uint32; left out: n above every group the server knows and min/max outside 1024..8192 (rfc4419 §3 bounds, RFC 8270/9142 forbid moduli below 2048), which the servers refuse with a disconnect (AsyncSSH, MINA) or ignore (Dropbear has no group exchange).
# rfc4419 §3 min, n and max in bits as three uint32 with 1024 <= min <= n <= max <= 8192 (one alternative per triple)
<gex_triple> ::= b'\x00\x00\x04\x00\x00\x00\x08\x00\x00\x00\x20\x00' | b'\x00\x00\x08\x00\x00\x00\x0c\x00\x00\x00\x20\x00' | b'\x00\x00\x04\x00\x00\x00\x04\x00\x00\x00\x08\x00' | b'\x00\x00\x04\x00\x00\x00\x20\x00\x00\x00\x20\x00' | b'\x00\x00\x08\x00\x00\x00\x10\x00\x00\x00\x10\x00' | b'\x00\x00\x08\x00\x00\x00\x08\x00\x00\x00\x08\x00' | b'\x00\x00\x04\x00\x00\x00\x04\x00\x00\x00\x20\x00' | b'\x00\x00\x04\x00\x00\x00\x10\x00\x00\x00\x20\x00' | b'\x00\x00\x08\x00\x00\x00\x20\x00\x00\x00\x20\x00' | b'\x00\x00\x04\x00\x00\x00\x0c\x00\x00\x00\x0c\x00' | b'\x00\x00\x10\x00\x00\x00\x18\x00\x00\x00\x20\x00'
# rfc4419 §5 preferred group size in bits as a uint32 with 1024 <= n <= 8192 (one alternative per value)
<gex_n> ::= b'\x00\x00\x04\x00' | b'\x00\x00\x08\x00' | b'\x00\x00\x0c\x00' | b'\x00\x00\x10\x00' | b'\x00\x00\x18\x00' | b'\x00\x00\x20\x00'
# rfc4419 §3 SSH_MSG_KEX_DH_GEX_REQUEST (34)
<p_c_gex_request> ::= b'\x22' <gex_triple>
# rfc4419 §3 GEX_REQUEST packet
<c_gex_request> ::= <pkt_len> <padlen> <p_c_gex_request> <padding_tx>
# rfc4419 §5 SSH_MSG_KEX_DH_GEX_REQUEST_OLD (30): preferred size only
<p_c_gex_request_old> ::= b'\x1e' <gex_n>
# rfc4419 §5 GEX_REQUEST_OLD packet
<c_gex_request_old> ::= <pkt_len> <padlen> <p_c_gex_request_old> <padding_tx>
# rfc4419 §3 SSH_MSG_KEX_DH_GEX_GROUP (31): safe prime p and generator g
<p_s_gex_group> ::= b'\x1f' <pstring> <pstring>
# rfc4419 §3 GEX_GROUP packet
<s_gex_group> ::= <pkt_len> <padlen> <p_s_gex_group> <padding_rx>
# rfc4419 §3 e = g^x mod p, 1 < e < p-1 (C90)
<gex_e_bytes> ::= <byte>+ := gex_gen_e()
# rfc4419 §3 e as mpint
<gex_e_string> ::= <len> <gex_e_bytes>
# rfc4419 §3 SSH_MSG_KEX_DH_GEX_INIT (32)
<p_c_gex_init> ::= b'\x20' <gex_e_string>
# rfc4419 §3 GEX_INIT packet
<c_gex_init> ::= <pkt_len> <padlen> <p_c_gex_init> <padding_tx>
# rfc4419 §3 SSH_MSG_KEX_DH_GEX_REPLY (33): K_S, f, signature of H
<p_s_gex_reply> ::= b'\x21' <kb_hostkey_str> <pstring> <sig_str>
# rfc4419 §3 GEX_REPLY packet
<s_gex_reply> ::= <pkt_len> <padlen> <p_s_gex_reply> <padding_rx>
# ======== key re-use of the session: NEWKEYS, RFC 4253 §7.3 ========
# rfc4253 §7.3 SSH_MSG_NEWKEYS (21)
<p_newkeys> ::= b'\x15'
# rfc4253 §7.3 NEWKEYS sent
<c_newkeys> ::= <pkt_len> <padlen> <p_newkeys> <padding_tx>
# rfc4253 §7.3 NEWKEYS received
<s_newkeys> ::= <pkt_len> <padlen> <p_newkeys> <padding_rx>
# ======== encrypted binary packet, RFC 4253 §6 with AES-GCM (RFC 5647 §7.2): packet_length in clear, then ciphertext, then 16-byte tag (C111-C113) ========
# rfc5647 §7.2 packet_length (plaintext, additional authenticated data)
<elen> ::= rb'[\x00-\xff]{4}'
# rfc5647 §7.2 one byte of the ciphertext
<ct_byte> ::= rb'[\x00-\xff]'
# rfc5647 §7.2 encrypted padding_length, payload and padding
<ct> ::= <ct_byte>{ct_n(<elen>)}
# rfc5647 §6.3 full 16-octet authentication tag (C111); rfc4253 §6.4 the mac of a CBC/CTR packet (20, 32 or 64 octets: mac_n gives the length of the negotiated MAC for a packet whose encrypted length the observer recorded)
<tag> ::= <ct_byte>{max(mac_n(<elen>) - 1, 0)} <byte_end>
# TODO (SERVER_OPAQUE): rule 'a data format a message carries has its own grammar' / 'count fields drive computed repetitions' is broken for the fields of received encrypted payloads (every s_* message after NEWKEYS except the literal-only ones). Reason, measured: forms tried against Dropbear (one run alone, 100 s): (1) fields as grammar rules with computed repetitions `<byte>{n}`: Fandango 1.3.2 raises StepException (RepetitionBounds over the converter sources of earlier messages) from the second received message with a string on, sessions are discarded; (2) fields as grammar rules with one alternative per string length (0..255, 0..1023 for extension values): k-path generation over that grammar made the median reply-to-request delay 800-1170 ms (3 servers in parallel) / 519 ms (alone, 11 sessions per 100 s); (3) this form (literal type byte + opaque rest + `where fields_ok`): median 155-293 ms. Every field format is checked by fields_ok in Python (a where on the received message), including the mandatory requirements of RFC 4251 §5; messages whose fields are fixed-width or literal are parsed by grammar rules (s_global_request_elev).
# rfc4252 §5.1 name-list content of 'authentications that can continue' (printable US-ASCII: the byte after it, the boolean, can never be part of it)
<ua_nl_body> ::= rb'[\x21-\x7e]*'
# rfc4252 §5.1 name-list 'authentications that can continue': length, then the names (the list content is checked by fields_ok M)
<ua_nl> ::= <len> <ua_nl_body>
# rfc4254 §5.4 request type name of a received CHANNEL_REQUEST (printable US-ASCII, rfc4250 §4.2: no whitespace; the byte after it, the want-reply boolean, is never part of it)
<creq_name_rx_body> ::= rb'[\x21-\x7e]+'
# rfc4254 §5.4 string request type of a received CHANNEL_REQUEST: length, then the name
<creq_name_rx> ::= <len> <creq_name_rx_body>
# TODO: rfc4251 §5 non-zero boolean 0x21-0x7e as the want-reply of a received CHANNEL_REQUEST (nearest <bool_true_rx>): Fandango 1.3.2 cannot count a repetition from a length parsed in the same string (StepException; the length is a where equality), so the name is the regex [\x21-\x7e]+ and the byte after it must not be one of its characters; a server that sends a want-reply value from 0x21 to 0x7e (instead of 1) is not accepted. No tested server does; 0x01-0x20 and 0x7f-0xff are.
# rfc4251 §5 a boolean that is TRUE: 'any non-zero value MUST be interpreted as TRUE'; the values 0x21-0x7e are the characters of the name before it and cannot end it (see the TODO above)
<bool_true_rx> ::= rb'[\x01-\x20\x7f-\xff]'
# rfc4254 §6.10 request name exit-status
<string_lit_exit_status> ::= b'\x00\x00\x00\x0b\x65\x78\x69\x74\x2d\x73\x74\x61\x74\x75\x73'
# rfc4254 §6.10 request name exit-signal
<string_lit_exit_signal> ::= b'\x00\x00\x00\x0b\x65\x78\x69\x74\x2d\x73\x69\x67\x6e\x61\x6c'
# rfc4254 §6.8 request name xon-xoff
<string_lit_xonxoff> ::= b'\x00\x00\x00\x08\x78\x6f\x6e\x2d\x78\x6f\x66\x66'
# ======== extension negotiation, RFC 8308 §2.3 ========
# rfc8308 §2.3 SSH_MSG_EXT_INFO (7) from the server
<s_ext_info> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ext_info>)
# payload of rfc8308 §2.3 SSH_MSG_EXT_INFO (7) from the server
<p_s_ext_info> ::= b'\x07' <rest> := unseal_packet(<s_ext_info>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ext_info> are not grammar rules (nearest <p_s_ext_info>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc8308 §3.3 extension name no-flow-control
<ext_c_name_nfc> ::= b'\x00\x00\x00\x0f\x6e\x6f\x2d\x66\x6c\x6f\x77\x2d\x63\x6f\x6e\x74\x72\x6f\x6c'
# rfc8308 §3.3 no-flow-control value 'p' (preferred) or 's' (supported)
<ext_c_val_nfc> ::= b'\x00\x00\x00\x01\x70' | b'\x00\x00\x00\x01\x73'
# rfc8308 §3.4 extension name elevation
<ext_c_name_elev> ::= b'\x00\x00\x00\x09\x65\x6c\x65\x76\x61\x74\x69\x6f\x6e'
# rfc8308 §3.4 elevation value y/n/d
<ext_c_val_elev> ::= b'\x00\x00\x00\x01\x79' | b'\x00\x00\x00\x01\x6e' | b'\x00\x00\x00\x01\x64'
# rfc8308 §2.5 an extension name the receiver does not know (it MUST be ignored)
<ext_c_name_unknown_text> ::= rb'[a-z]{3,8}@fan\.example'
# rfc8308 §2.5 unknown extension name string
<ext_c_name_unknown> ::= <len> <ext_c_name_unknown_text>
# rfc8308 §2.5 extension value: any byte sequence, null bytes included
<ext_c_val_any_text> ::= rb'[\x00-\xff]{1,8}'
# rfc8308 §2.5 extension value string
<ext_c_val_any> ::= <len> <ext_c_val_any_text>
# rfc8308 §3.1 extension name server-sig-algs (only servers send it)
<ext_c_name_ssa> ::= b'\x00\x00\x00\x0f\x73\x65\x72\x76\x65\x72\x2d\x73\x69\x67\x2d\x61\x6c\x67\x73'
# rfc8308 §3.1 public key algorithm list value
<ext_c_val_ssa> ::= b'\x00\x00\x00\x18\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x2c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36'
# rfc8308 §3.2 extension name delay-compression
<ext_c_name_dc> ::= b'\x00\x00\x00\x11\x64\x65\x6c\x61\x79\x2d\x63\x6f\x6d\x70\x72\x65\x73\x73\x69\x6f\x6e'
# rfc8308 §3.2 delay-compression value: the name-list of compression algorithms client-to-server and the name-list server-to-client, each one of zlib,none / none,zlib / zlib / none (16 forms)
<ext_c_val_dc> ::= b'\x00\x00\x00\x1a\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x1a\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62' | b'\x00\x00\x00\x15\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65\x00\x00\x00\x04\x7a\x6c\x69\x62' | b'\x00\x00\x00\x15\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65\x00\x00\x00\x04\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x1a\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x1a\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62' | b'\x00\x00\x00\x15\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62\x00\x00\x00\x04\x7a\x6c\x69\x62' | b'\x00\x00\x00\x15\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62\x00\x00\x00\x04\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x15\x00\x00\x00\x04\x7a\x6c\x69\x62\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x15\x00\x00\x00\x04\x7a\x6c\x69\x62\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62' | b'\x00\x00\x00\x10\x00\x00\x00\x04\x7a\x6c\x69\x62\x00\x00\x00\x04\x7a\x6c\x69\x62' | b'\x00\x00\x00\x10\x00\x00\x00\x04\x7a\x6c\x69\x62\x00\x00\x00\x04\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x15\x00\x00\x00\x04\x6e\x6f\x6e\x65\x00\x00\x00\x09\x7a\x6c\x69\x62\x2c\x6e\x6f\x6e\x65' | b'\x00\x00\x00\x15\x00\x00\x00\x04\x6e\x6f\x6e\x65\x00\x00\x00\x09\x6e\x6f\x6e\x65\x2c\x7a\x6c\x69\x62' | b'\x00\x00\x00\x10\x00\x00\x00\x04\x6e\x6f\x6e\x65\x00\x00\x00\x04\x7a\x6c\x69\x62' | b'\x00\x00\x00\x10\x00\x00\x00\x04\x6e\x6f\x6e\x65\x00\x00\x00\x04\x6e\x6f\x6e\x65'
# rfc8308 §3.2 delay-compression value that lists zlib@openssh.com, which is not a valid name here (breaks the MUST NOT)
<ext_c_val_dc_bad> ::= b'\x00\x00\x00\x21\x00\x00\x00\x15\x7a\x6c\x69\x62\x40\x6f\x70\x65\x6e\x73\x73\x68\x2e\x63\x6f\x6d\x2c\x6e\x6f\x6e\x65\x00\x00\x00\x04\x6e\x6f\x6e\x65'
# rfc8308 §3 client extension pair (delay-compression has its own message <c_ext_info_dc>: a client that signals it takes the states of <dc_state_service>, rfc8308 §3.2.1)
<ext_c_pair> ::= <ext_c_name_nfc> <ext_c_val_nfc> | <ext_c_name_elev> <ext_c_val_elev> | <ext_c_name_unknown> <ext_c_val_any> | <ext_c_name_ssa> <ext_c_val_ssa>
# rfc8308 §3.2 SSH_MSG_NEWCOMPRESS (8), the trigger message of the client for delay-compression (use: <newcompress_use>; without a negotiated extension: <newcompress_ok>, <newcompress_abort>: UNIMPLEMENTED or a disconnect)
<c_newcompress> ::= <elen> <ct> <tag> := seal_packet(<p_c_newcompress>)
# payload of rfc8308 §3.2 SSH_MSG_NEWCOMPRESS (8), the trigger message of the client for delay-compression (use: <newcompress_use>; without a negotiated extension: <newcompress_ok>, <newcompress_abort>: UNIMPLEMENTED or a disconnect)
<p_c_newcompress> ::= b'\x08' := unseal_packet(<c_newcompress>)
# rfc8308 §2.3 nr-extensions: the number of extension pairs that follow (0 to 3 sent)
<ext_c_nr> ::= rb'\x00\x00\x00[\x00-\x03]'
# rfc8308 §2.3 nr-extensions followed by that many extension pairs (count-driven repetition)
<ext_c_pairs> ::= <ext_c_nr> <ext_c_pair>{n_of(<ext_c_nr>)}
# rfc8308 §2.3 SSH_MSG_EXT_INFO (7) from the client (only after the server's ext-info-s)
<c_ext_info> ::= <elen> <ct> <tag> := seal_packet(<p_c_ext_info>)
# payload of rfc8308 §2.3 SSH_MSG_EXT_INFO (7) from the client (only after the server's ext-info-s)
<p_c_ext_info> ::= b'\x07' <ext_c_pairs> := unseal_packet(<c_ext_info>)
# rfc8308 §2.3 nr-extensions of an EXT_INFO that carries delay-compression: 1 to 4 pairs
<ext_c_nr_dc> ::= rb'\x00\x00\x00[\x01-\x04]'
# rfc8308 §3.2 SSH_MSG_EXT_INFO of the client that offers delay-compression (and as many other pairs as nr-extensions counts); a client that sends it MUST NOT initiate a key re-exchange until rfc8308 §3.2.1 allows it: the states after it are <dc_state_service>, <dc_state_auth>, <dc_conn>
<c_ext_info_dc> ::= <elen> <ct> <tag> := seal_packet(<p_c_ext_info_dc>)
# payload of rfc8308 §3.2 SSH_MSG_EXT_INFO of the client that offers delay-compression (and as many other pairs as nr-extensions counts); a client that sends it MUST NOT initiate a key re-exchange until rfc8308 §3.2.1 allows it: the states after it are <dc_state_service>, <dc_state_auth>, <dc_conn>
<p_c_ext_info_dc> ::= b'\x07' <ext_c_nr_dc> <ext_c_name_dc> <ext_c_val_dc> <ext_c_pair>{n_of_m1(<ext_c_nr_dc>)} := unseal_packet(<c_ext_info_dc>)
# rfc8308 §3.2 SSH_MSG_EXT_INFO whose delay-compression value names zlib@openssh.com, which is not valid in this extension (the spec makes no reaction mandatory)
<c_ext_info_bad_dc> ::= <elen> <ct> <tag> := seal_packet(<p_c_ext_info_bad_dc>)
# payload of rfc8308 §3.2 SSH_MSG_EXT_INFO whose delay-compression value names zlib@openssh.com, which is not valid in this extension (the spec makes no reaction mandatory)
<p_c_ext_info_bad_dc> ::= b'\x07' b'\x00\x00\x00\x01' <ext_c_name_dc> <ext_c_val_dc_bad> := unseal_packet(<c_ext_info_bad_dc>)
# rfc8308 §2.4 SSH_MSG_EXT_INFO of the client that is not the next packet after its first NEWKEYS (breaks the MUST; the spec makes no reaction mandatory: the server answers UNIMPLEMENTED, ignores it or disconnects)
<c_ext_info_late> ::= <elen> <ct> <tag> := seal_packet(<p_c_ext_info_late>)
# payload of rfc8308 §2.4 SSH_MSG_EXT_INFO of the client that is not the next packet after its first NEWKEYS (breaks the MUST; the spec makes no reaction mandatory: the server answers UNIMPLEMENTED, ignores it or disconnects)
<p_c_ext_info_late> ::= b'\x07' <ext_c_pairs> := unseal_packet(<c_ext_info_late>)
# ======== transport messages usable at any time: IGNORE, DEBUG, UNIMPLEMENTED, DISCONNECT (RFC 4253 §11) ========
# rfc4253 §11.2 data of SSH_MSG_IGNORE (arbitrary)
<ign_data_tx> ::= rb'[\x00-\xff]{0,8}'
# rfc4253 §11.2 IGNORE data string
<ignore_data> ::= <len> <ign_data_tx>
# rfc4253 §11.2 SSH_MSG_IGNORE (2) from the client
<c_ignore> ::= <elen> <ct> <tag> := seal_packet(<p_c_ignore>)
# payload of rfc4253 §11.2 SSH_MSG_IGNORE (2) from the client
<p_c_ignore> ::= b'\x02' <ignore_data> := unseal_packet(<c_ignore>)
# rfc4253 §11.2 SSH_MSG_IGNORE (2) from the server
<s_ignore> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ignore>)
# payload of rfc4253 §11.2 SSH_MSG_IGNORE (2) from the server
<p_s_ignore> ::= b'\x02' <rest> := unseal_packet(<s_ignore>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ignore> are not grammar rules (nearest <p_s_ignore>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §11.3 debug message text
<debug_msg_text> ::= rb'[\x20-\x7e]{0,16}'
# rfc4253 §11.3 debug message string
<debug_msg> ::= <len> <debug_msg_text>
# rfc4253 §11.3 SSH_MSG_DEBUG (4) from the client
<c_debug> ::= <elen> <ct> <tag> := seal_packet(<p_c_debug>)
# payload of rfc4253 §11.3 SSH_MSG_DEBUG (4) from the client
<p_c_debug> ::= b'\x04' <sent_boolean> <debug_msg> b'\x00\x00\x00\x00' := unseal_packet(<c_debug>)
# rfc4253 §11.3 SSH_MSG_DEBUG (4) from the server
<s_debug> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_debug>)
# payload of rfc4253 §11.3 SSH_MSG_DEBUG (4) from the server
<p_s_debug> ::= b'\x04' <rest> := unseal_packet(<s_debug>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_debug> are not grammar rules (nearest <p_s_debug>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED (3) from the client (reply to an unrecognized server message)
<c_unimplemented> ::= <elen> <ct> <tag> := seal_packet(<p_c_unimplemented>)
# payload of rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED (3) from the client (reply to an unrecognized server message)
<p_c_unimplemented> ::= b'\x03' <u32> := unseal_packet(<c_unimplemented>)
# rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED (3) from the server (reply to an unrecognized message)
<s_unimplemented> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_unimplemented>)
# payload of rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED (3) from the server (reply to an unrecognized message)
<p_s_unimplemented> ::= b'\x03' <rest> := unseal_packet(<s_unimplemented>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_unimplemented> are not grammar rules (nearest <p_s_unimplemented>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §11.1 SSH_MSG_DISCONNECT (1) from the server
<s_disconnect> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_disconnect>)
# payload of rfc4253 §11.1 SSH_MSG_DISCONNECT (1) from the server
<p_s_disconnect> ::= b'\x01' <rest> := unseal_packet(<s_disconnect>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_disconnect> are not grammar rules (nearest <p_s_disconnect>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §11.1 description text
<disc_descr_text> ::= rb'[\x20-\x7e]{0,16}'
# rfc4253 §11.1 description string
<disc_descr> ::= <len> <disc_descr_text>
# rfc4253 §11.1 SSH_MSG_DISCONNECT (1) from the client
<c_disconnect> ::= <elen> <ct> <tag> := seal_packet(<p_c_disconnect>)
# payload of rfc4253 §11.1 SSH_MSG_DISCONNECT (1) from the client
<p_c_disconnect> ::= b'\x01' <disconnect_reason_tx> <disc_descr> b'\x00\x00\x00\x00' := unseal_packet(<c_disconnect>)
# rfc4253 §11.1 SSH_MSG_DISCONNECT (1) of the client before the keys are in use
<p_c_disconnect_plain> ::= b'\x01' <disconnect_reason_tx> <disc_descr> b'\x00\x00\x00\x00'
# rfc4253 §11.1 SSH_MSG_DISCONNECT packet of the client before the keys are in use
<c_disconnect_plain> ::= <pkt_len> <padlen> <p_c_disconnect_plain> <padding_tx>
# ======== service request, RFC 4253 §10 ========
# rfc4250 §4.7 service name ssh-userauth
<svc_userauth> ::= <string_lit_userauth>
# rfc4250 §4.7 'ssh-userauth' as string
<string_lit_userauth> ::= b'\x00\x00\x00\x0c\x73\x73\x68\x2d\x75\x73\x65\x72\x61\x75\x74\x68'
# rfc4250 §4.7 service name ssh-connection
<svc_connection> ::= <string_lit_connection>
# rfc4250 §4.7 'ssh-connection' as string
<string_lit_connection> ::= b'\x00\x00\x00\x0e\x73\x73\x68\x2d\x63\x6f\x6e\x6e\x65\x63\x74\x69\x6f\x6e'
# rfc4253 §10 a service the server does not know
<svc_unknown_text> ::= rb'[a-z]{3,10}@fan\.example'
# rfc4253 §10 unknown service name string
<svc_unknown> ::= <len> <svc_unknown_text>
# rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for ssh-userauth
<c_service_request_userauth> ::= <elen> <ct> <tag> := seal_packet(<p_c_service_request_userauth>)
# payload of rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for ssh-userauth
<p_c_service_request_userauth> ::= b'\x05' <svc_userauth> := unseal_packet(<c_service_request_userauth>)
# rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for ssh-connection before authentication
<c_service_request_connection> ::= <elen> <ct> <tag> := seal_packet(<p_c_service_request_connection>)
# payload of rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for ssh-connection before authentication
<p_c_service_request_connection> ::= b'\x05' <svc_connection> := unseal_packet(<c_service_request_connection>)
# rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for an unknown service
<c_service_request_unknown> ::= <elen> <ct> <tag> := seal_packet(<p_c_service_request_unknown>)
# payload of rfc4253 §10 SSH_MSG_SERVICE_REQUEST (5) for an unknown service
<p_c_service_request_unknown> ::= b'\x05' <svc_unknown> := unseal_packet(<c_service_request_unknown>)
# rfc4253 §10 SSH_MSG_SERVICE_ACCEPT (6)
<s_service_accept> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_service_accept>)
# payload of rfc4253 §10 SSH_MSG_SERVICE_ACCEPT (6)
<p_s_service_accept> ::= b'\x06' <rest> := unseal_packet(<s_service_accept>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_service_accept> are not grammar rules (nearest <p_s_service_accept>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# ======== user authentication, RFC 4252 ========
# rfc4252 §5.2 method name none
<meth_none> ::= b'\x00\x00\x00\x04\x6e\x6f\x6e\x65'
# rfc4252 §8 method name password
<meth_password> ::= b'\x00\x00\x00\x08\x70\x61\x73\x73\x77\x6f\x72\x64'
# rfc4252 §7 method name publickey
<meth_publickey> ::= b'\x00\x00\x00\x09\x70\x75\x62\x6c\x69\x63\x6b\x65\x79'
# rfc4252 §9 method name hostbased
<meth_hostbased> ::= b'\x00\x00\x00\x09\x68\x6f\x73\x74\x62\x61\x73\x65\x64'
# rfc4256 §3.1 method name keyboard-interactive
<meth_kbdint> ::= b'\x00\x00\x00\x14\x6b\x65\x79\x62\x6f\x61\x72\x64\x2d\x69\x6e\x74\x65\x72\x61\x63\x74\x69\x76\x65'
# rfc4462 §3.2 method name gssapi-with-mic
<meth_gssapi> ::= b'\x00\x00\x00\x0f\x67\x73\x73\x61\x70\x69\x2d\x77\x69\x74\x68\x2d\x6d\x69\x63'
# rfc4252 §5 an authentication method the server does not know
<meth_unknown_text> ::= rb'[a-z]{3,10}@fan\.example'
# rfc4252 §5 unknown method name string
<meth_unknown> ::= <len> <meth_unknown_text>
# rfc4252 §5 USERAUTH_REQUEST (50) header: configured user, service ssh-connection
<ua_head_valid> ::= b'\x32' <user_valid> <string_lit_connection>
# rfc4252 §5 USERAUTH_REQUEST header with a user name the server does not have (C57)
<ua_head_bad_user> ::= b'\x32' <user_bad> <string_lit_connection>
# rfc4252 §5 USERAUTH_REQUEST header with a service name that does not exist (C56)
<ua_head_bad_service> ::= b'\x32' <user_valid> <svc_unknown>
# rfc4252 §5 USERAUTH_REQUEST for a non-existent service: authentication is never accepted (C56)
<c_ua_bad_service> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_bad_service>)
# payload of rfc4252 §5 USERAUTH_REQUEST for a non-existent service: authentication is never accepted (C56)
<p_c_ua_bad_service> ::= <ua_head_bad_service> <meth_none> := unseal_packet(<c_ua_bad_service>)
# rfc4252 §5.2 USERAUTH_REQUEST method none
<c_ua_none> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_none>)
# payload of rfc4252 §5.2 USERAUTH_REQUEST method none
<p_c_ua_none> ::= <ua_head_valid> <meth_none> := unseal_packet(<c_ua_none>)
# rfc4252 §5.2 USERAUTH_REQUEST method none for a non-existent user
<c_ua_none_bad_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_none_bad_user>)
# payload of rfc4252 §5.2 USERAUTH_REQUEST method none for a non-existent user
<p_c_ua_none_bad_user> ::= <ua_head_bad_user> <meth_none> := unseal_packet(<c_ua_none_bad_user>)
# rfc4252 §5 USERAUTH_REQUEST with an unknown method (answered with FAILURE)
<c_ua_unknown_method> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_unknown_method>)
# payload of rfc4252 §5 USERAUTH_REQUEST with an unknown method (answered with FAILURE)
<p_c_ua_unknown_method> ::= <ua_head_valid> <meth_unknown> := unseal_packet(<c_ua_unknown_method>)
# rfc4252 §8 USERAUTH_REQUEST method password with the valid password
<c_ua_password> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password>)
# payload of rfc4252 §8 USERAUTH_REQUEST method password with the valid password
<p_c_ua_password> ::= <ua_head_valid> <meth_password> <bool_false> <password_valid> := unseal_packet(<c_ua_password>)
# rfc4252 §8 USERAUTH_REQUEST method password with a wrong password
<c_ua_password_bad_pw> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_bad_pw>)
# payload of rfc4252 §8 USERAUTH_REQUEST method password with a wrong password
<p_c_ua_password_bad_pw> ::= <ua_head_valid> <meth_password> <bool_false> <password_bad> := unseal_packet(<c_ua_password_bad_pw>)
# rfc4252 §8 USERAUTH_REQUEST method password for a non-existent user
<c_ua_password_bad_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_bad_user>)
# payload of rfc4252 §8 USERAUTH_REQUEST method password for a non-existent user
<p_c_ua_password_bad_user> ::= <ua_head_bad_user> <meth_password> <bool_false> <password_valid> := unseal_packet(<c_ua_password_bad_user>)
# rfc4252 §8 USERAUTH_REQUEST method password with change flag TRUE (old, new password)
<c_ua_password_change> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_change>)
# payload of rfc4252 §8 USERAUTH_REQUEST method password with change flag TRUE (old, new password)
<p_c_ua_password_change> ::= <ua_head_valid> <meth_password> <bool_true> <password_valid> <password_bad> := unseal_packet(<c_ua_password_change>)
# rfc4256 §3.1 USERAUTH_REQUEST method keyboard-interactive (language tag and submethods empty, C71)
<c_ua_kbdint> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_kbdint>)
# payload of rfc4256 §3.1 USERAUTH_REQUEST method keyboard-interactive (language tag and submethods empty, C71)
<p_c_ua_kbdint> ::= <ua_head_valid> <meth_kbdint> <lang_tag_empty> <submethods_empty> := unseal_packet(<c_ua_kbdint>)
# rfc4256 §3.1 empty language tag
<lang_tag_empty> ::= b'\x00\x00\x00\x00'
# rfc4256 §3.1 empty submethods (client has no knowledge of preferences)
<submethods_empty> ::= b'\x00\x00\x00\x00'
# rfc4256 §3.1 submethods hint
<submethods_text> ::= rb'[a-z]{3,10}'
# rfc4256 §3.1 submethods string
<submethods_hint> ::= <len> <submethods_text>
# rfc4256 §3.1 USERAUTH_REQUEST keyboard-interactive with a submethods hint
<c_ua_kbdint_submethods> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_kbdint_submethods>)
# payload of rfc4256 §3.1 USERAUTH_REQUEST keyboard-interactive with a submethods hint
<p_c_ua_kbdint_submethods> ::= <ua_head_valid> <meth_kbdint> <lang_tag_empty> <submethods_hint> := unseal_packet(<c_ua_kbdint_submethods>)
# rfc4256 §3.1 keyboard-interactive for a non-existent user
<c_ua_kbdint_bad_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_kbdint_bad_user>)
# payload of rfc4256 §3.1 keyboard-interactive for a non-existent user
<p_c_ua_kbdint_bad_user> ::= <ua_head_bad_user> <meth_kbdint> <lang_tag_empty> <submethods_empty> := unseal_packet(<c_ua_kbdint_bad_user>)
# rfc8709 §3 public key algorithm ssh-ed25519
<pk_algo_name> ::= b'\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39'
# rfc4252 §7 public key blob of the configured Ed25519 key (string 'ssh-ed25519', string key)
<pk_blob> ::= b'\x00\x00\x00\x33\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x20\x03\xa1\x07\xbf\xf3\xce\x10\xbe\x1d\x70\xdd\x18\xe7\x4b\xc0\x99\x67\xe4\xd6\x30\x9b\xa5\x0d\x5f\x1d\xdc\x86\x64\x12\x55\x31\xb8'
# rfc4252 §7 public key blob of an Ed25519 key the server does not know
<pk_blob_bad> ::= b'\x00\x00\x00\x33\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x20' <byte>{32}
# rfc4252 §7 USERAUTH_REQUEST publickey query (boolean FALSE) with the configured key
<c_ua_pubkey_query> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query (boolean FALSE) with the configured key
<p_c_ua_pubkey_query> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_name> <pk_blob> := unseal_packet(<c_ua_pubkey_query>)
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown key
<c_ua_pubkey_query_bad_key> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_bad_key>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown key
<p_c_ua_pubkey_query_bad_key> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_name> <pk_blob_bad> := unseal_packet(<c_ua_pubkey_query_bad_key>)
# rfc4252 §7 an unsupported public key algorithm (C65)
<pk_algo_unsupported> ::= b'\x00\x00\x00\x13\x73\x73\x68\x2d\x66\x61\x6e\x2d\x75\x6e\x73\x75\x70\x70\x6f\x72\x74\x65\x64'
# rfc4252 §7 USERAUTH_REQUEST publickey with an unsupported public key algorithm (rejected, C65)
<c_ua_pubkey_unsupported_algo> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_unsupported_algo>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey with an unsupported public key algorithm (rejected, C65)
<p_c_ua_pubkey_unsupported_algo> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_unsupported> <pk_blob_bad> := unseal_packet(<c_ua_pubkey_unsupported_algo>)
# rfc4252 §7 Ed25519 signature over session id and request fields
<pk_sig_value> ::= <byte>{64} := pubkey_signature_value()
# rfc4252 §7 signature blob (string 'ssh-ed25519', string signature) over the session identifier and the request fields
<pk_sig_signed> ::= b'\x00\x00\x00\x53\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x40' <pk_sig_value>
# rfc4252 §7 USERAUTH_REQUEST publickey signed with the configured key
<c_ua_pubkey_signed> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_signed>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey signed with the configured key
<p_c_ua_pubkey_signed> ::= <ua_head_valid> <meth_publickey> <bool_true> <pk_algo_name> <pk_blob> <pk_sig_signed> := unseal_packet(<c_ua_pubkey_signed>)
# rfc4252 §7 invalid signature blob
<pk_sig_bad> ::= b'\x00\x00\x00\x53\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x40' <byte>{64}
# rfc4252 §7 USERAUTH_REQUEST publickey with an invalid signature
<c_ua_pubkey_bad_sig> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_bad_sig>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey with an invalid signature
<p_c_ua_pubkey_bad_sig> ::= <ua_head_valid> <meth_publickey> <bool_true> <pk_algo_name> <pk_blob> <pk_sig_bad> := unseal_packet(<c_ua_pubkey_bad_sig>)
# rfc4252 §9 client host name
<hb_host> ::= b'\x00\x00\x00\x12\x63\x6c\x69\x65\x6e\x74\x2e\x66\x61\x6e\x2e\x65\x78\x61\x6d\x70\x6c\x65'
# rfc4252 §9 USERAUTH_REQUEST hostbased (host key unknown to the server)
<c_ua_hostbased> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_hostbased>)
# payload of rfc4252 §9 USERAUTH_REQUEST hostbased (host key unknown to the server)
<p_c_ua_hostbased> ::= <ua_head_valid> <meth_hostbased> <pk_algo_name> <pk_blob_bad> <hb_host> <user_valid> <pk_sig_bad> := unseal_packet(<c_ua_hostbased>)
# rfc4462 §3.2 mechanism OID, DER of the Kerberos 5 OID 1.2.840.113554.1.2.2
<gss_oid> ::= b'\x00\x00\x00\x0b\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02'
# rfc4462 §3.2 mechanism OID no server supports (DER of 1.2.3.4)
<gss_oid_other> ::= b'\x00\x00\x00\x05\x06\x03\x2a\x03\x04'
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering one OID
<c_ua_gssapi> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering one OID
<p_c_ua_gssapi> ::= <ua_head_valid> <meth_gssapi> b'\x00\x00\x00\x01' <gss_oid> := unseal_packet(<c_ua_gssapi>)
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering only an OID the server does not support (the server MUST send USERAUTH_FAILURE)
<c_ua_gssapi_unsupported> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_unsupported>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering only an OID the server does not support (the server MUST send USERAUTH_FAILURE)
<p_c_ua_gssapi_unsupported> ::= <ua_head_valid> <meth_gssapi> b'\x00\x00\x00\x01' <gss_oid_other> := unseal_packet(<c_ua_gssapi_unsupported>)
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering two OIDs in order of preference: the first one the server supports is chosen
<c_ua_gssapi_multi> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_multi>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering two OIDs in order of preference: the first one the server supports is chosen
<p_c_ua_gssapi_multi> ::= <ua_head_valid> <meth_gssapi> b'\x00\x00\x00\x02' <gss_oid_other> <gss_oid> := unseal_packet(<c_ua_gssapi_multi>)
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering no OID (n = 0)
<c_ua_gssapi_empty> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_empty>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic offering no OID (n = 0)
<p_c_ua_gssapi_empty> ::= <ua_head_valid> <meth_gssapi> b'\x00\x00\x00\x00' := unseal_packet(<c_ua_gssapi_empty>)
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic for a user name the server does not have (second kind of request)
<c_ua_gssapi_bad_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_bad_user>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic for a user name the server does not have (second kind of request)
<p_c_ua_gssapi_bad_user> ::= <ua_head_bad_user> <meth_gssapi> b'\x00\x00\x00\x01' <gss_oid> := unseal_packet(<c_ua_gssapi_bad_user>)
# rfc4252 §5.1 SSH_MSG_USERAUTH_FAILURE (51)
<s_ua_failure> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_failure>)
# payload of rfc4252 §5.1 SSH_MSG_USERAUTH_FAILURE (51)
<p_s_ua_failure> ::= b'\x33' <ua_nl> <boolean> := unseal_packet(<s_ua_failure>)
# rfc4252 §5.1 SSH_MSG_USERAUTH_SUCCESS (52)
<s_ua_success> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_success>)
# payload of rfc4252 §5.1 SSH_MSG_USERAUTH_SUCCESS (52)
<p_s_ua_success> ::= b'\x34' := unseal_packet(<s_ua_success>)
# rfc4252 §5.4 SSH_MSG_USERAUTH_BANNER (53)
<s_ua_banner> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_banner>)
# payload of rfc4252 §5.4 SSH_MSG_USERAUTH_BANNER (53)
<p_s_ua_banner> ::= b'\x35' <rest> := unseal_packet(<s_ua_banner>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ua_banner> are not grammar rules (nearest <p_s_ua_banner>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4252 §7 SSH_MSG_USERAUTH_PK_OK (60)
<s_ua_pk_ok> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_pk_ok>)
# payload of rfc4252 §7 SSH_MSG_USERAUTH_PK_OK (60)
<p_s_ua_pk_ok> ::= b'\x3c' <rest> := unseal_packet(<s_ua_pk_ok>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ua_pk_ok> are not grammar rules (nearest <p_s_ua_pk_ok>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4252 §8 SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (60)
<s_ua_passwd_changereq> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_passwd_changereq>)
# payload of rfc4252 §8 SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (60)
<p_s_ua_passwd_changereq> ::= b'\x3c' <rest> := unseal_packet(<s_ua_passwd_changereq>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ua_passwd_changereq> are not grammar rules (nearest <p_s_ua_passwd_changereq>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4256 §3.2 SSH_MSG_USERAUTH_INFO_REQUEST (60): name, instruction, language tag, num-prompts, prompts
<s_ua_info_request> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_info_request>)
# payload of rfc4256 §3.2 SSH_MSG_USERAUTH_INFO_REQUEST (60): name, instruction, language tag, num-prompts, prompts
<p_s_ua_info_request> ::= b'\x3c' <rest> := unseal_packet(<s_ua_info_request>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ua_info_request> are not grammar rules (nearest <p_s_ua_info_request>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# ======== global requests, RFC 4254 §4 ========
# rfc4254 §7.1 request name tcpip-forward
<grq_tcpip> ::= b'\x00\x00\x00\x0d\x74\x63\x70\x69\x70\x2d\x66\x6f\x72\x77\x61\x72\x64'
# rfc4254 §7.1 request name cancel-tcpip-forward
<grq_cancel> ::= b'\x00\x00\x00\x14\x63\x61\x6e\x63\x65\x6c\x2d\x74\x63\x70\x69\x70\x2d\x66\x6f\x72\x77\x61\x72\x64'
# rfc4254 §4 a global request the server does not know
<grq_unknown_text> ::= rb'[a-z]{3,10}@fan\.example'
# rfc4254 §4 unknown global request name
<grq_unknown> ::= <len> <grq_unknown_text>
# rfc4254 §7.1 address to bind: IPv4 loopback
<ba_loop4> ::= b'127.0.0.1'
# rfc4254 §7.1 address to bind 'localhost': loopback addresses only
<ba_localhost> ::= b'localhost'
# rfc4254 §7.1 address to bind '0.0.0.0': all IPv4 addresses
<ba_any4> ::= b'0.0.0.0'
# rfc4254 §7.1 address to bind '::': all IPv6 addresses
<ba_any6> ::= b'::'
# rfc4254 §7.1 address to bind '::1': IPv6 loopback
<ba_loop6> ::= b'::1'
# rfc4254 §7.1 address to bind
<bind_addr_text_ne> ::= <ba_loop4> | <ba_localhost> | <ba_any4>
# rfc4254 §7.1 address string
<bind_addr> ::= <len> <bind_addr_text_ne>
# rfc4254 §7.1 port 0: the server allocates a port and returns it in REQUEST_SUCCESS
<bind_port_zero> ::= b'\x00\x00\x00\x00'
# rfc4254 §7.1 port number to bind (target resource from SSH_FORWARD_PORTS)
<bind_port_res> ::= <u32> := forward_port()
# rfc4254 §7.1 port number to bind
<bind_port> ::= <bind_port_zero> | <bind_port_res>
# rfc4254 §7.1 SSH_MSG_GLOBAL_REQUEST tcpip-forward with want reply TRUE
<c_global_tcpip_forward> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_tcpip_forward>)
# payload of rfc4254 §7.1 SSH_MSG_GLOBAL_REQUEST tcpip-forward with want reply TRUE
<p_c_global_tcpip_forward> ::= b'\x50' <grq_tcpip> b'\x01' <bind_addr> <bind_port> := unseal_packet(<c_global_tcpip_forward>)
# rfc4254 §4 SSH_MSG_GLOBAL_REQUEST unknown, want reply TRUE (answered with REQUEST_FAILURE)
<c_global_unknown> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_unknown>)
# payload of rfc4254 §4 SSH_MSG_GLOBAL_REQUEST unknown, want reply TRUE (answered with REQUEST_FAILURE)
<p_c_global_unknown> ::= b'\x50' <grq_unknown> b'\x01' := unseal_packet(<c_global_unknown>)
# rfc4254 §4 SSH_MSG_GLOBAL_REQUEST unknown, want reply FALSE (no response, C79)
<c_global_unknown_noreply> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_unknown_noreply>)
# payload of rfc4254 §4 SSH_MSG_GLOBAL_REQUEST unknown, want reply FALSE (no response, C79)
<p_c_global_unknown_noreply> ::= b'\x50' <grq_unknown> b'\x00' := unseal_packet(<c_global_unknown_noreply>)
# rfc4254 §4 SSH_MSG_REQUEST_SUCCESS (81), optional response data (port for tcpip-forward, §7.1)
<s_request_success> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_request_success>)
# payload of rfc4254 §4 SSH_MSG_REQUEST_SUCCESS (81), optional response data (port for tcpip-forward, §7.1)
<p_s_request_success> ::= b'\x51' <u32>? := unseal_packet(<s_request_success>)
# rfc4254 §4 SSH_MSG_REQUEST_FAILURE (82)
<s_request_failure> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_request_failure>)
# payload of rfc4254 §4 SSH_MSG_REQUEST_FAILURE (82)
<p_s_request_failure> ::= b'\x52' := unseal_packet(<s_request_failure>)
# rfc4254 §4 SSH_MSG_GLOBAL_REQUEST (80) from the server with want reply TRUE (answered with REQUEST_FAILURE)
<s_global_request_wr> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_global_request_wr>)
# payload of rfc4254 §4 SSH_MSG_GLOBAL_REQUEST (80) from the server with want reply TRUE (answered with REQUEST_FAILURE)
<p_s_global_request_wr> ::= b'\x50' <rest> := unseal_packet(<s_global_request_wr>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_global_request_wr> are not grammar rules (nearest <p_s_global_request_wr>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4254 §4 SSH_MSG_GLOBAL_REQUEST (80) from the server with want reply FALSE (no response)
<s_global_request_nr> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_global_request_nr>)
# payload of rfc4254 §4 SSH_MSG_GLOBAL_REQUEST (80) from the server with want reply FALSE (no response)
<p_s_global_request_nr> ::= b'\x50' <rest> := unseal_packet(<s_global_request_nr>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_global_request_nr> are not grammar rules (nearest <p_s_global_request_nr>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc8308 §3.4 request name elevation
<string_lit_elevation> ::= b'\x00\x00\x00\x09\x65\x6c\x65\x76\x61\x74\x69\x6f\x6e'
# rfc8308 §3.4 elevation indication of the server: byte 80, string 'elevation', boolean want reply FALSE, boolean elevation performed
<s_global_request_elev> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_global_request_elev>)
# payload of rfc8308 §3.4 elevation indication of the server: byte 80, string 'elevation', boolean want reply FALSE, boolean elevation performed
<p_s_global_request_elev> ::= b'\x50' <string_lit_elevation> <bool_false> <boolean> := unseal_packet(<s_global_request_elev>)
# rfc4254 §4 SSH_MSG_REQUEST_FAILURE (82), reply to a global request of the server
<c_request_failure> ::= <elen> <ct> <tag> := seal_packet(<p_c_request_failure>)
# payload of rfc4254 §4 SSH_MSG_REQUEST_FAILURE (82), reply to a global request of the server
<p_c_request_failure> ::= b'\x52' := unseal_packet(<c_request_failure>)
# ======== channels, RFC 4254 §5 ========
# rfc4254 §5.1 sender channel (our channel number)
<chan_local> ::= <u32> := new_local_channel()
# rfc4254 §5.1 recipient channel: the sender channel of the OPEN_CONFIRMATION
<chan_recip> ::= <u32>
# rfc4254 §5.2 initial window size
<chan_window> ::= b'\x00\x00\x00\x00' | b'\xff\xff\xff\xff' | b'\x00\x20\x00\x00' | b'\x00\x10\x00\x00' | b'\x00\x01\x00\x00' | b'\x00\x00\x08\x00'
# rfc4254 §5.2 maximum packet size, at most 32768 (C82)
<chan_maxpkt> ::= b'\x00\x00\x01\x00' | b'\x00\x00\x80\x00' | b'\x00\x00\x40\x00' | b'\x00\x00\x10\x00' | b'\x00\x00\x04\x00'
# rfc4254 §6.1 channel type session
<ct_session> ::= b'\x00\x00\x00\x07\x73\x65\x73\x73\x69\x6f\x6e'
# rfc4254 §7.2 channel type direct-tcpip
<ct_direct> ::= b'\x00\x00\x00\x0c\x64\x69\x72\x65\x63\x74\x2d\x74\x63\x70\x69\x70'
# rfc4254 §5.1 a channel type the server does not know
<ct_unknown_text> ::= rb'[a-z]{3,10}@fan\.example'
# rfc4254 §5.1 unknown channel type string
<ct_unknown> ::= <len> <ct_unknown_text>
# rfc4254 §7.2 host to connect to
<dt_host_text> ::= rb'(127\.0\.0\.1|localhost)'
# rfc4254 §7.2 host string
<dt_host> ::= <len> <dt_host_text>
# rfc4254 §7.2 port to connect to
<dt_port> ::= <u32> := forward_port()
# rfc4254 §6.1 SSH_MSG_CHANNEL_OPEN (90) session
<c_chan_open_session> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_open_session>)
# payload of rfc4254 §6.1 SSH_MSG_CHANNEL_OPEN (90) session
<p_c_chan_open_session> ::= b'\x5a' <ct_session> <chan_local> <chan_window> <chan_maxpkt> := unseal_packet(<c_chan_open_session>)
# rfc4254 §5.3 sender channel: the number of a channel that is closed (the party may then reuse the channel number), a fresh number if none is closed yet
<chan_local_reuse> ::= <u32> := reuse_local_channel()
# rfc4254 §5.3 SSH_MSG_CHANNEL_OPEN (90) session with the channel number of a closed channel (F14)
<c_chan_open_session_reuse> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_open_session_reuse>)
# payload of rfc4254 §5.3 SSH_MSG_CHANNEL_OPEN (90) session with the channel number of a closed channel (F14)
<p_c_chan_open_session_reuse> ::= b'\x5a' <ct_session> <chan_local_reuse> <chan_window> <chan_maxpkt> := unseal_packet(<c_chan_open_session_reuse>)
# rfc4254 §7.2 SSH_MSG_CHANNEL_OPEN (90) direct-tcpip
<c_chan_open_direct> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_open_direct>)
# payload of rfc4254 §7.2 SSH_MSG_CHANNEL_OPEN (90) direct-tcpip
<p_c_chan_open_direct> ::= b'\x5a' <ct_direct> <chan_local> <chan_window> <chan_maxpkt> <dt_host> <dt_port> <dt_host> <dt_port> := unseal_packet(<c_chan_open_direct>)
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN of an unknown channel type (answered with OPEN_FAILURE code 3, C80)
<c_chan_open_unknown> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_open_unknown>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN of an unknown channel type (answered with OPEN_FAILURE code 3, C80)
<p_c_chan_open_unknown> ::= b'\x5a' <ct_unknown> <chan_local> <chan_window> <chan_maxpkt> := unseal_packet(<c_chan_open_unknown>)
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_CONFIRMATION (91)
<s_chan_open_conf> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_open_conf>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_CONFIRMATION (91)
<p_s_chan_open_conf> ::= b'\x5b' <u32> <u32> <u32> <u32> <rest> := unseal_packet(<s_chan_open_conf>)
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92) with reason code (C36)
<s_chan_open_fail> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_open_fail>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92) with reason code (C36)
<p_s_chan_open_fail> ::= b'\x5c' <u32> <reason_code_rx> <rest> := unseal_packet(<s_chan_open_fail>)
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92) answering a channel type the recipient does not understand: the reason code MUST be SSH_OPEN_UNKNOWN_CHANNEL_TYPE (C80)
<s_chan_open_fail_unknown> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_open_fail_unknown>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92) answering a channel type the recipient does not understand: the reason code MUST be SSH_OPEN_UNKNOWN_CHANNEL_TYPE (C80)
<p_s_chan_open_fail_unknown> ::= b'\x5c' <u32> <ocr_unknown_channel_type> <rest> := unseal_packet(<s_chan_open_fail_unknown>)
# rfc4254 §7.2 channel type forwarded-tcpip
<string_lit_forwarded> ::= b'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d\x74\x63\x70\x69\x70'
# rfc4254 §6.3.2 channel type x11
<string_lit_x11> ::= b'\x00\x00\x00\x03\x78\x31\x31'
# rfc4254 §7.2 CHANNEL_OPEN forwarded-tcpip of the server: sender channel, initial window, maximum packet size, then the address that was connected, the port that was connected, the originator address and port (strings: checked by where, see TODO SERVER_OPAQUE)
<p_ch_open_fwd> ::= b'\x5a' <string_lit_forwarded> <u32> <u32> <u32> <rest>
# rfc4254 §6.3.2 CHANNEL_OPEN x11 of the server: sender channel, initial window, maximum packet size, originator address string, originator port
<p_ch_open_x11> ::= b'\x5a' <string_lit_x11> <u32> <u32> <u32> <rest>
# rfc4254 §5.1 length and first bytes of a channel type string that is neither forwarded-tcpip nor x11
<ch_type_other> ::= rb'\x00\x00\x00[\x00-\x02\x04-\x0e\x10-\xff]' | rb'\x00\x00[\x01-\xff][\x00-\xff]' | rb'\x00[\x01-\xff][\x00-\xff]{2}' | rb'[\x01-\xff][\x00-\xff]{3}' | rb'\x00\x00\x00\x03[\x00-\x77\x79-\xff][\x00-\xff]{2}' | rb'\x00\x00\x00\x03\x78[\x00-\x30\x32-\xff][\x00-\xff]{1}' | rb'\x00\x00\x00\x03\x78\x31[\x00-\x30\x32-\xff]' | rb'\x00\x00\x00\x0f[\x00-\x65\x67-\xff][\x00-\xff]{14}' | rb'\x00\x00\x00\x0f\x66[\x00-\x6e\x70-\xff][\x00-\xff]{13}' | rb'\x00\x00\x00\x0f\x66\x6f[\x00-\x71\x73-\xff][\x00-\xff]{12}' | rb'\x00\x00\x00\x0f\x66\x6f\x72[\x00-\x76\x78-\xff][\x00-\xff]{11}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77[\x00-\x60\x62-\xff][\x00-\xff]{10}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61[\x00-\x71\x73-\xff][\x00-\xff]{9}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72[\x00-\x63\x65-\xff][\x00-\xff]{8}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64[\x00-\x64\x66-\xff][\x00-\xff]{7}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65[\x00-\x63\x65-\xff][\x00-\xff]{6}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64[\x00-\x2c\x2e-\xff][\x00-\xff]{5}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d[\x00-\x73\x75-\xff][\x00-\xff]{4}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d\x74[\x00-\x62\x64-\xff][\x00-\xff]{3}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d\x74\x63[\x00-\x6f\x71-\xff][\x00-\xff]{2}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d\x74\x63\x70[\x00-\x68\x6a-\xff][\x00-\xff]{1}' | rb'\x00\x00\x00\x0f\x66\x6f\x72\x77\x61\x72\x64\x65\x64\x2d\x74\x63\x70\x69[\x00-\x6f\x71-\xff]'
# rfc4254 §5.1 CHANNEL_OPEN of any other channel type of the server
<p_ch_open_other> ::= b'\x5a' <ch_type_other> <rest>
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN (90) from the server: forwarded-tcpip (§7.2), x11 (§6.3.2) or another type
<s_chan_open> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_open>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN (90) from the server: forwarded-tcpip (§7.2), x11 (§6.3.2) or another type
<p_s_chan_open> ::= <p_ch_open_fwd> | <p_ch_open_x11> | <p_ch_open_other> := unseal_packet(<s_chan_open>)
# rfc4254 §5.1 reason codes other than 1 to 4 (0x00000000 and 5..0xFFFFFFFF, the private use range 0xFE000000 to 0xFFFFFFFF included)
<ocr_other_rx> ::= rb'\x00\x00\x00[\x00\x05-\xff]' | rb'\x00\x00[\x01-\xff][\x00-\xff]' | rb'\x00[\x01-\xff][\x00-\xff]{2}' | rb'[\x01-\xff][\x00-\xff]{3}'
# rfc4254 §5.1 reason code of an OPEN_FAILURE (received)
<reason_code_rx> ::= <ocr_admin> | <ocr_connect_failed> | <ocr_unknown_channel_type> | <ocr_resource> | <ocr_other_rx>
# rfc4254 §5.2 SSH_EXTENDED_DATA_STDERR = 1
<edt_stderr> ::= b'\x00\x00\x00\x01'
# rfc4250 §4.9.1 an unassigned extended data type code (2)
<edt_unassigned> ::= b'\x00\x00\x00\x02'
# rfc4250 §4.9.1 an extended data type code of the private use range 0xFE000000..0xFFFFFFFF
<edt_private> ::= b'\xfe\x00\x00\x00'
# rfc4254 §5.2 data_type_code of a received CHANNEL_EXTENDED_DATA: SSH_EXTENDED_DATA_STDERR (1) or any other value
<ext_dtc_rx> ::= <edt_stderr> | rb'\x00\x00\x00[\x00\x02-\xff]' | rb'\x00\x00[\x01-\xff][\x00-\xff]' | rb'\x00[\x01-\xff][\x00-\xff]{2}' | rb'[\x01-\xff][\x00-\xff]{3}'
# rfc4254 §5.2 data_type_code of a sent CHANNEL_EXTENDED_DATA
<edt_tx> ::= <edt_stderr> | <edt_unassigned> | <edt_private>
# rfc4254 §5.2 SSH_MSG_CHANNEL_EXTENDED_DATA (95) sent by the client
<c_chan_ext_data> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_ext_data>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_EXTENDED_DATA (95) sent by the client
<p_c_chan_ext_data> ::= b'\x5f' <chan_recip> <edt_tx> <data_str> := unseal_packet(<c_chan_ext_data>)
# rfc4254 §5.2 channel data (where equality chan_data_text_of: 1 to 64 bytes, at most what the window that is left and the maximum packet size of the OPEN_CONFIRMATION allow)
<data_text> ::= rb'[\x20-\x7e]{1,64}'
# rfc4254 §5.2 data string
<data_str> ::= <len> <data_text>
# rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94)
<c_chan_data> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_data>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94)
<p_c_chan_data> ::= b'\x5e' <chan_recip> <data_str> := unseal_packet(<c_chan_data>)
# rfc4254 §5.2 / rfc4253 §6.1 a data block as large as the peer's window and maximum packet size allow (up to 4096 bytes)
<data_big_text> ::= rb'[a-z]+'
# rfc4254 §5.2 large data string
<data_big> ::= <len> <data_big_text>
# rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) filling the largest packet the peer accepts (rfc4253 §6.1: 32768 payload bytes, 35000 in all)
<c_chan_data_big> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_data_big>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) filling the largest packet the peer accepts (rfc4253 §6.1: 32768 payload bytes, 35000 in all)
<p_c_chan_data_big> ::= b'\x5e' <chan_recip> <data_big> := unseal_packet(<c_chan_data_big>)
# rfc4254 §5.2 / rfc4253 §6.1 data as large as the peer's window and maximum packet size allow, up to 32759 bytes (a CHANNEL_DATA payload of 32768 bytes, C11)
<data_huge_text> ::= rb'[a-z]+'
# rfc4254 §5.2 huge data string
<data_huge> ::= <len> <data_huge_text>
# TODO: rfc4253 §6.1 / rules 'the content of each message determines where the message ends' and 'each session parses one way' (nearest <ct_huge>): the ciphertext and tag of the 32768-byte payload packet <c_chan_data_huge> are one regex token of unbounded length; no where ties it to <elen>, and the token also derives the bytes of a following message. Forms and request delays measured against Dropbear (one run alone): (1) `<ct_byte>{n_of(<elen>)}` <tag> as for every other packet: 14272 ms per request (32000 repetition nodes), far over the 500 ms limit; (2) this token `rb'[\x00-\xff]{20,}'`: ~150 ms. The packet is only sent (never parsed from a server), the server's reply decides the next state, and every session that sends it ends in an exchange that goes on with the server's next message, so the unbounded token does not change how the session parses.
# rfc5647 §7.2 ciphertext and tag of a sent packet as one token (a packet of 32 kB as <ct_byte> nodes takes seconds to build, see the TODO above)
<ct_huge> ::= rb'[\x00-\xff]{20,}'
# rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) of up to 32000 bytes: packets of 32768 bytes of payload and 35000 bytes in all must be processed (rfc4253 §6.1, C11, F22)
<c_chan_data_huge> ::= <elen> <ct_huge> := seal_packet(<p_c_chan_data_huge>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) of up to 32000 bytes: packets of 32768 bytes of payload and 35000 bytes in all must be processed (rfc4253 §6.1, C11, F22)
<p_c_chan_data_huge> ::= b'\x5e' <chan_recip> <data_huge> := unseal_packet(<c_chan_data_huge>)
# rfc4254 §5.2 data of one byte more than the peer's window or maximum packet size allows (C12)
<data_over_text> ::= rb'[a-z]+'
# rfc4254 §5.2 data string beyond the window or the maximum packet size
<data_over> ::= <len> <data_over_text>
# rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) with one byte more than the window that is left or the maximum packet size allows: breaks 'No data may be sent ... until window space is available' and the maximum packet size (F12); the spec makes no reaction mandatory
<c_chan_data_over> ::= <elen> <ct_huge> := seal_packet(<p_c_chan_data_over>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) with one byte more than the window that is left or the maximum packet size allows: breaks 'No data may be sent ... until window space is available' and the maximum packet size (F12); the spec makes no reaction mandatory
<p_c_chan_data_over> ::= b'\x5e' <chan_recip> <data_over> := unseal_packet(<c_chan_data_over>)
# rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) from the server
<s_chan_data> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_data>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_DATA (94) from the server
<p_s_chan_data> ::= b'\x5e' <u32> <rest> := unseal_packet(<s_chan_data>)
# rfc4254 §5.2 SSH_MSG_CHANNEL_EXTENDED_DATA (95) with data_type_code (C37)
<s_chan_ext_data> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_ext_data>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_EXTENDED_DATA (95) with data_type_code (C37)
<p_s_chan_ext_data> ::= b'\x5f' <u32> <ext_dtc_rx> <rest> := unseal_packet(<s_chan_ext_data>)
# rfc4254 §5.1 SSH_OPEN_UNKNOWN_CHANNEL_TYPE = 3 (C80)
<ocr_unknown_channel_type> ::= b'\x00\x00\x00\x03'
# rfc4254 §5.2 bytes to add (the window stays below 2^32-1, C81)
<window_add> ::= b'\x00\x00\x00\x00' | b'\x00\x00\x00\x01' | b'\x00\x00\x04\x00' | b'\x00\x01\x00\x00' | b'\x00\x10\x00\x00'
# rfc4254 §5.2 SSH_MSG_CHANNEL_WINDOW_ADJUST (93)
<c_chan_window_adjust> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_window_adjust>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_WINDOW_ADJUST (93)
<p_c_chan_window_adjust> ::= b'\x5d' <chan_recip> <window_add> := unseal_packet(<c_chan_window_adjust>)
# rfc4254 §5.2 SSH_MSG_CHANNEL_WINDOW_ADJUST (93) from the server
<s_chan_window_adjust> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_window_adjust>)
# payload of rfc4254 §5.2 SSH_MSG_CHANNEL_WINDOW_ADJUST (93) from the server
<p_s_chan_window_adjust> ::= b'\x5d' <u32> <u32> := unseal_packet(<s_chan_window_adjust>)
# rfc4254 §5.3 SSH_MSG_CHANNEL_EOF (96)
<c_chan_eof> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_eof>)
# payload of rfc4254 §5.3 SSH_MSG_CHANNEL_EOF (96)
<p_c_chan_eof> ::= b'\x60' <chan_recip> := unseal_packet(<c_chan_eof>)
# rfc4254 §5.3 SSH_MSG_CHANNEL_EOF (96) from the server
<s_chan_eof> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_eof>)
# payload of rfc4254 §5.3 SSH_MSG_CHANNEL_EOF (96) from the server
<p_s_chan_eof> ::= b'\x60' <u32> := unseal_packet(<s_chan_eof>)
# rfc4254 §5.3 SSH_MSG_CHANNEL_CLOSE (97)
<c_chan_close> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_close>)
# payload of rfc4254 §5.3 SSH_MSG_CHANNEL_CLOSE (97)
<p_c_chan_close> ::= b'\x61' <chan_recip> := unseal_packet(<c_chan_close>)
# rfc4254 §5.3 SSH_MSG_CHANNEL_CLOSE (97) from the server
<s_chan_close> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_close>)
# payload of rfc4254 §5.3 SSH_MSG_CHANNEL_CLOSE (97) from the server
<p_s_chan_close> ::= b'\x61' <u32> := unseal_packet(<s_chan_close>)
# rfc4254 §5.4 SSH_MSG_CHANNEL_SUCCESS (99)
<s_chan_success> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_success>)
# payload of rfc4254 §5.4 SSH_MSG_CHANNEL_SUCCESS (99)
<p_s_chan_success> ::= b'\x63' <u32> := unseal_packet(<s_chan_success>)
# rfc4254 §5.4 SSH_MSG_CHANNEL_FAILURE (100)
<s_chan_failure> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_chan_failure>)
# payload of rfc4254 §5.4 SSH_MSG_CHANNEL_FAILURE (100)
<p_s_chan_failure> ::= b'\x64' <u32> := unseal_packet(<s_chan_failure>)
# ======== channel requests, RFC 4254 §6 ========
# rfc4254 §6.2 request pty-req
<req_pty> ::= b'\x00\x00\x00\x07\x70\x74\x79\x2d\x72\x65\x71'
# rfc4254 §6.4 request env
<req_env> ::= b'\x00\x00\x00\x03\x65\x6e\x76'
# rfc4254 §6.5 request shell
<req_shell> ::= b'\x00\x00\x00\x05\x73\x68\x65\x6c\x6c'
# rfc4254 §6.5 request exec
<req_exec> ::= b'\x00\x00\x00\x04\x65\x78\x65\x63'
# rfc4254 §6.5 request subsystem
<req_subsystem> ::= b'\x00\x00\x00\x09\x73\x75\x62\x73\x79\x73\x74\x65\x6d'
# rfc4254 §6.7 request window-change
<req_winch> ::= b'\x00\x00\x00\x0d\x77\x69\x6e\x64\x6f\x77\x2d\x63\x68\x61\x6e\x67\x65'
# rfc4254 §6.8 request xon-xoff
<req_xonxoff> ::= b'\x00\x00\x00\x08\x78\x6f\x6e\x2d\x78\x6f\x66\x66'
# rfc4254 §6.9 request signal
<req_signal> ::= b'\x00\x00\x00\x06\x73\x69\x67\x6e\x61\x6c'
# rfc4254 §6.3.1 request x11-req
<req_x11> ::= b'\x00\x00\x00\x07\x78\x31\x31\x2d\x72\x65\x71'
# rfc4335 §3 request break
<req_break> ::= b'\x00\x00\x00\x05\x62\x72\x65\x61\x6b'
# rfc4254 §5.4 a channel request the server does not know
<req_unknown_text> ::= rb'[a-z]{3,10}@fan\.example'
# rfc4254 §5.4 unknown request type string
<req_unknown> ::= <len> <req_unknown_text>
# rfc4254 §6.2 TERM environment variable value
<term_text> ::= rb'(xterm|vt100|linux|dumb)'
# rfc4254 §6.2 terminal type string
<term_str> ::= <len> <term_text>
# rfc4254 §6.2 terminal dimension in characters/rows or pixels; zero values are ignored (C84)
<dim> ::= b'\x00\x00\x00\x00' | b'\x00\x00\x00\x18' | b'\x00\x00\x00\x50' | b'\x00\x00\x00\x84' | b'\x00\x00\x02\x80'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 1
<tty_vintr> ::= b'\x01'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 2
<tty_vquit> ::= b'\x02'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 3
<tty_verase> ::= b'\x03'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 4
<tty_vkill> ::= b'\x04'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 5
<tty_veof> ::= b'\x05'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 6
<tty_veol> ::= b'\x06'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 7
<tty_veol2> ::= b'\x07'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 8
<tty_vstart> ::= b'\x08'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 9
<tty_vstop> ::= b'\x09'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 10
<tty_vsusp> ::= b'\x0a'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 11
<tty_vdsusp> ::= b'\x0b'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 12
<tty_vreprint> ::= b'\x0c'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 13
<tty_vwerase> ::= b'\x0d'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 14
<tty_vlnext> ::= b'\x0e'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 15
<tty_vflush> ::= b'\x0f'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 16
<tty_vswtch> ::= b'\x10'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 17
<tty_vstatus> ::= b'\x11'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 18
<tty_vdiscard> ::= b'\x12'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 30
<tty_ignpar> ::= b'\x1e'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 31
<tty_parmrk> ::= b'\x1f'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 32
<tty_inpck> ::= b'\x20'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 33
<tty_istrip> ::= b'\x21'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 34
<tty_inlcr> ::= b'\x22'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 35
<tty_igncr> ::= b'\x23'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 36
<tty_icrnl> ::= b'\x24'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 37
<tty_iuclc> ::= b'\x25'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 38
<tty_ixon> ::= b'\x26'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 39
<tty_ixany> ::= b'\x27'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 40
<tty_ixoff> ::= b'\x28'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 41
<tty_imaxbel> ::= b'\x29'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 42
<tty_iutf8> ::= b'\x2a'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 50
<tty_isig> ::= b'\x32'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 51
<tty_icanon> ::= b'\x33'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 52
<tty_xcase> ::= b'\x34'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 53
<tty_echo> ::= b'\x35'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 54
<tty_echoe> ::= b'\x36'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 55
<tty_echok> ::= b'\x37'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 56
<tty_echonl> ::= b'\x38'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 57
<tty_noflsh> ::= b'\x39'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 58
<tty_tostop> ::= b'\x3a'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 59
<tty_iexten> ::= b'\x3b'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 60
<tty_echoctl> ::= b'\x3c'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 61
<tty_echoke> ::= b'\x3d'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 62
<tty_pendin> ::= b'\x3e'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 70
<tty_opost> ::= b'\x46'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 71
<tty_olcuc> ::= b'\x47'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 72
<tty_onlcr> ::= b'\x48'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 73
<tty_ocrnl> ::= b'\x49'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 74
<tty_onocr> ::= b'\x4a'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 75
<tty_onlret> ::= b'\x4b'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 90
<tty_cs7> ::= b'\x5a'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 91
<tty_cs8> ::= b'\x5b'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 92
<tty_parenb> ::= b'\x5c'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 93
<tty_parodd> ::= b'\x5d'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 128
<tty_ispeed> ::= b'\x80'
# rfc4254 §8 / rfc8160 §3 terminal mode opcode 129
<tty_ospeed> ::= b'\x81'
# rfc4254 §8 terminal mode opcodes (IUTF8 has its own rule with its two arguments)
<tty_opcode> ::= <tty_vintr> | <tty_vquit> | <tty_verase> | <tty_vkill> | <tty_veof> | <tty_veol> | <tty_veol2> | <tty_vstart> | <tty_vstop> | <tty_vsusp> | <tty_vdsusp> | <tty_vreprint> | <tty_vwerase> | <tty_vlnext> | <tty_vflush> | <tty_vswtch> | <tty_vstatus> | <tty_vdiscard> | <tty_ignpar> | <tty_parmrk> | <tty_inpck> | <tty_istrip> | <tty_inlcr> | <tty_igncr> | <tty_icrnl> | <tty_iuclc> | <tty_ixon> | <tty_ixany> | <tty_ixoff> | <tty_imaxbel> | <tty_isig> | <tty_icanon> | <tty_xcase> | <tty_echo> | <tty_echoe> | <tty_echok> | <tty_echonl> | <tty_noflsh> | <tty_tostop> | <tty_iexten> | <tty_echoctl> | <tty_echoke> | <tty_pendin> | <tty_opost> | <tty_olcuc> | <tty_onlcr> | <tty_ocrnl> | <tty_onocr> | <tty_onlret> | <tty_cs7> | <tty_cs8> | <tty_parenb> | <tty_parodd> | <tty_ispeed> | <tty_ospeed>
# rfc8160 §3 IUTF8 argument: 0 (disabled) or 1 (enabled)
<tty_iutf8_arg> ::= b'\x00\x00\x00\x00' | b'\x00\x00\x00\x01'
# rfc4254 §8 opcodes 160-255 are undefined: they cause parsing to stop
<tty_undef_op> ::= rb'[\xa0-\xff]'
# rfc4254 §8 terminal mode argument (uint32)
<tty_arg> ::= <u32>
# rfc4254 §8 TTY_OP_END
<tty_end> ::= b'\x00'
# rfc4254 §8 encoded terminal modes stream terminated by TTY_OP_END (C38)
<tty_modes_list> ::= (<tty_opcode> <tty_arg>){0,6} (<tty_iutf8> <tty_iutf8_arg>)? <tty_end> | (<tty_opcode> <tty_arg>){0,3} <tty_undef_op> <tty_arg>
# rfc4254 §6.2 encoded terminal modes string
<tty_modes> ::= <len> <tty_modes_list>
# rfc4254 §5.4 SSH_MSG_CHANNEL_REQUEST (98) recipient channel
<chan_req_head> ::= b'\x62' <chan_recip>
# rfc4254 §6.2 pty-req (TERM, width/height chars, width/height pixels, encoded modes)
<c_creq_pty> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_pty>)
# payload of rfc4254 §6.2 pty-req (TERM, width/height chars, width/height pixels, encoded modes)
<p_c_creq_pty> ::= <chan_req_head> <req_pty> b'' <term_str> <dim> <dim> <dim> <dim> <tty_modes> := unseal_packet(<c_creq_pty>)
# rfc4254 §6.4 environment variable name
<env_name_text> ::= rb'[A-Z_]{1,8}'
# rfc4254 §6.4 env name string
<env_name> ::= <len> <env_name_text>
# rfc4254 §6.4 environment variable value
<env_val_text> ::= rb'[ -~]{1,12}'
# rfc4254 §6.4 env value string
<env_val_ne> ::= <len> <env_val_text>
# rfc4254 §6.4 empty environment variable value
<env_val_empty> ::= b'\x00\x00\x00\x00'
# rfc4254 §6.4 env value string
<env_val> ::= <env_val_ne> | <env_val_empty>
# rfc4254 §6.4 env request
<c_creq_env> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_env>)
# payload of rfc4254 §6.4 env request
<p_c_creq_env> ::= <chan_req_head> <req_env> b'' <env_name> <env_val> := unseal_packet(<c_creq_env>)
# rfc4254 §6.5 shell request
<c_creq_shell> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_shell>)
# payload of rfc4254 §6.5 shell request
<p_c_creq_shell> ::= <chan_req_head> <req_shell> b'' := unseal_packet(<c_creq_shell>)
# rfc4254 §6.5 exec request
<c_creq_exec> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_exec>)
# payload of rfc4254 §6.5 exec request
<p_c_creq_exec> ::= <chan_req_head> <req_exec> b'' <exec_cmd> := unseal_packet(<c_creq_exec>)
# rfc4254 §6.5 subsystem request
<c_creq_subsystem> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_subsystem>)
# payload of rfc4254 §6.5 subsystem request
<p_c_creq_subsystem> ::= <chan_req_head> <req_subsystem> b'' <subsystem_name> := unseal_packet(<c_creq_subsystem>)
# rfc4254 §6.7 window-change (no reply)
<c_creq_winch> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_winch>)
# payload of rfc4254 §6.7 window-change (no reply)
<p_c_creq_winch> ::= <chan_req_head> <req_winch> b'\x00' <dim> <dim> <dim> <dim> := unseal_packet(<c_creq_winch>)
# rfc4254 §6.8 xon-xoff (client can do)
<c_creq_xonxoff> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_xonxoff>)
# payload of rfc4254 §6.8 xon-xoff (client can do)
<p_c_creq_xonxoff> ::= <chan_req_head> <req_xonxoff> b'\x00' <sent_boolean> := unseal_packet(<c_creq_xonxoff>)
# rfc4254 §6.9 signal name ABRT
<sig_abrt> ::= b'\x00\x00\x00\x04\x41\x42\x52\x54'
# rfc4254 §6.9 signal name ALRM
<sig_alrm> ::= b'\x00\x00\x00\x04\x41\x4c\x52\x4d'
# rfc4254 §6.9 signal name FPE
<sig_fpe> ::= b'\x00\x00\x00\x03\x46\x50\x45'
# rfc4254 §6.9 signal name HUP
<sig_hup> ::= b'\x00\x00\x00\x03\x48\x55\x50'
# rfc4254 §6.9 signal name ILL
<sig_ill> ::= b'\x00\x00\x00\x03\x49\x4c\x4c'
# rfc4254 §6.9 signal name INT
<sig_int> ::= b'\x00\x00\x00\x03\x49\x4e\x54'
# rfc4254 §6.9 signal name KILL
<sig_kill> ::= b'\x00\x00\x00\x04\x4b\x49\x4c\x4c'
# rfc4254 §6.9 signal name PIPE
<sig_pipe> ::= b'\x00\x00\x00\x04\x50\x49\x50\x45'
# rfc4254 §6.9 signal name QUIT
<sig_quit> ::= b'\x00\x00\x00\x04\x51\x55\x49\x54'
# rfc4254 §6.9 signal name SEGV
<sig_segv> ::= b'\x00\x00\x00\x04\x53\x45\x47\x56'
# rfc4254 §6.9 signal name TERM
<sig_term> ::= b'\x00\x00\x00\x04\x54\x45\x52\x4d'
# rfc4254 §6.9 signal name USR1
<sig_usr1> ::= b'\x00\x00\x00\x04\x55\x53\x52\x31'
# rfc4254 §6.9 signal name USR2
<sig_usr2> ::= b'\x00\x00\x00\x04\x55\x53\x52\x32'
# rfc4254 §6.9 additional signal name of the form sig-name@xyz
<sig_ext_text> ::= rb'[a-z]{3,8}@fan\.example'
# rfc4254 §6.9 additional signal name string
<sig_ext> ::= <len> <sig_ext_text>
# rfc4254 §6.10 length and first bytes of a signal name of the form sig-name@xyz (other than the 13 registry names, which have their own alternatives; the name is checked by fields_ok)
<sig_name_rx_local> ::= rb'\x00\x00\x00[\x05-\xff]' | rb'\x00\x00[\x01-\xff][\x00-\xff]' | rb'\x00[\x01-\xff][\x00-\xff]{2}' | rb'[\x01-\xff][\x00-\xff]{3}' | rb'\x00\x00\x00\x03@[\x00-\xff]{2}' | rb'\x00\x00\x00\x03[\x00-\xff]@[\x00-\xff]' | rb'\x00\x00\x00\x03[\x00-\xff]{2}@' | rb'\x00\x00\x00\x04@[\x00-\xff]{3}' | rb'\x00\x00\x00\x04[\x00-\xff]@[\x00-\xff]{2}' | rb'\x00\x00\x00\x04[\x00-\xff]{2}@[\x00-\xff]' | rb'\x00\x00\x00\x04[\x00-\xff]{3}@'
# rfc4254 §6.10 signal name of exit-signal: one name of the registry (the core dumped boolean follows)
<sig_name_reg_rx> ::= <sig_abrt> | <sig_alrm> | <sig_fpe> | <sig_hup> | <sig_ill> | <sig_int> | <sig_kill> | <sig_pipe> | <sig_quit> | <sig_segv> | <sig_term> | <sig_usr1> | <sig_usr2>
# rfc4254 §6.9 signal names
<sig_name> ::= <sig_abrt> | <sig_alrm> | <sig_fpe> | <sig_hup> | <sig_ill> | <sig_int> | <sig_kill> | <sig_pipe> | <sig_quit> | <sig_segv> | <sig_term> | <sig_usr1> | <sig_usr2> | <sig_ext>
# rfc4254 §6.9 signal request (no reply)
<c_creq_signal> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_signal>)
# payload of rfc4254 §6.9 signal request (no reply)
<p_c_creq_signal> ::= <chan_req_head> <req_signal> b'\x00' <sig_name> := unseal_packet(<c_creq_signal>)
# rfc4254 §6.3.1 x11 authentication protocol
<x11_proto_text> ::= rb'(MIT-MAGIC-COOKIE-1)'
# rfc4254 §6.3.1 protocol string
<x11_proto> ::= <len> <x11_proto_text>
# rfc4254 §6.3.1 x11 authentication cookie, hexadecimal encoded (C85)
<x11_cookie_text> ::= rb'[0-9a-f]{32}'
# rfc4254 §6.3.1 cookie string
<x11_cookie> ::= <len> <x11_cookie_text>
# rfc4254 §6.3.1 x11-req
<c_creq_x11> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_x11>)
# payload of rfc4254 §6.3.1 x11-req
<p_c_creq_x11> ::= <chan_req_head> <req_x11> b'' <sent_boolean> <x11_proto> <x11_cookie> <u32> := unseal_packet(<c_creq_x11>)
# rfc4335 §3 break-length in milliseconds: 0 (default length), below 500, 500..3000 and above 3000 are distinct cases
<break_len> ::= b'\x00\x00\x00\x00' | b'\x00\x00\x00\x64' | b'\x00\x00\x01\xf4' | b'\x00\x00\x03\xe8' | b'\x00\x00\x0b\xb8' | b'\x00\x00\x13\x88'
# rfc4335 §3 break request
<c_creq_break> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_break>)
# payload of rfc4335 §3 break request
<p_c_creq_break> ::= <chan_req_head> <req_break> b'' <break_len> := unseal_packet(<c_creq_break>)
# rfc4254 §5.4 channel request unknown to the server, want reply TRUE (CHANNEL_FAILURE)
<c_creq_unknown> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_unknown>)
# payload of rfc4254 §5.4 channel request unknown to the server, want reply TRUE (CHANNEL_FAILURE)
<p_c_creq_unknown> ::= <chan_req_head> <req_unknown> b'\x01' := unseal_packet(<c_creq_unknown>)
# rfc4254 §6.10 exit-status (server)
<s_creq_exit_status> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_creq_exit_status>)
# payload of rfc4254 §6.10 exit-status (server)
<p_s_creq_exit_status> ::= b'\x62' <u32> <string_lit_exit_status> <bool_false> <u32> := unseal_packet(<s_creq_exit_status>)
# rfc4254 §6.10 exit-signal (server): string 'exit-signal', boolean FALSE, signal name, core dumped, error message UTF-8, language tag
<s_creq_exit_signal> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_creq_exit_signal>)
# payload of rfc4254 §6.10 exit-signal (server): string 'exit-signal', boolean FALSE, signal name, core dumped, error message UTF-8, language tag
<p_s_creq_exit_signal> ::= b'\x62' <u32> <string_lit_exit_signal> <bool_false> (<sig_name_reg_rx> <boolean> <rest> | <sig_name_rx_local> <rest>) := unseal_packet(<s_creq_exit_signal>)
# rfc4254 §6.8 xon-xoff (server): string 'xon-xoff', boolean FALSE, boolean client can do
<s_creq_xonxoff> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_creq_xonxoff>)
# payload of rfc4254 §6.8 xon-xoff (server): string 'xon-xoff', boolean FALSE, boolean client can do
<p_s_creq_xonxoff> ::= b'\x62' <u32> <string_lit_xonxoff> <bool_false> <boolean> := unseal_packet(<s_creq_xonxoff>)
# rfc4254 §5.4 other channel request of the server, want reply FALSE (no response)
<s_creq_other_nr> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_creq_other_nr>)
# payload of rfc4254 §5.4 other channel request of the server, want reply FALSE (no response)
<p_s_creq_other_nr> ::= b'\x62' <u32> <creq_name_rx> <bool_false> <rest> := unseal_packet(<s_creq_other_nr>)
# rfc4254 §5.4 other channel request of the server, want reply TRUE (CHANNEL_FAILURE as the reply)
<s_creq_other_wr> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_creq_other_wr>)
# payload of rfc4254 §5.4 other channel request of the server, want reply TRUE (CHANNEL_FAILURE as the reply)
<p_s_creq_other_wr> ::= b'\x62' <u32> <creq_name_rx> <bool_true_rx> <rest> := unseal_packet(<s_creq_other_wr>)
# TODO: rfc4256 §3.4 num-responses and responses (nearest <kbd_resp_list>, rules 'count fields drive computed repetitions' and 'a where ties the count to the earlier message'): num-responses and the responses are one token <kbd_resp_list> produced by a recalling generator and checked by the where kbd_list_ok(x, 0, True), which compares the count with the num-prompts of the observed INFO_REQUEST and parses the strings (forms tried: `<kbd_n> <kbd_response>{n_of(<kbd_n>)}` and a where `int_of(<x>.<kbd_n>) == num_prompts()` on a separate count field, both below). Measured with Fandango 1.3.2: a computed repetition {n_of(<kbd_n>)} behind a count field that is recalled from the observed INFO_REQUEST made Fandango evaluate RepetitionBounds(<kbd_n> <= |<kbd_response_valid>| <= <kbd_n>) before <kbd_n> had a value (StepException / TypeError, logged 1200 times in one session of an AsyncSSH probe: the session stalled for minutes in the generation of the response, the stall the harness saw as 146 s of silence); a where equality on the count has the same problem. The observer (SshState.num_prompts) records the num-prompts of the INFO_REQUEST, the generator recalls it, the where states the rule (count equals num-prompts, every response is a string with the configured value).
# rfc4256 §3.4 num-responses equal to the num-prompts of the INFO_REQUEST, followed by that many responses (the configured password, C74/C77/C78)
<kbd_resp_list> ::= rb'[\x00-\xff]*' := kbd_resp_valid()
# rfc4256 §3.4 num-responses equal to the num-prompts, followed by that many wrong responses
<kbd_resp_list_bad> ::= rb'[\x00-\xff]*' := kbd_resp_bad()
# rfc4256 §3.4 num-responses (num-prompts + 1) followed by that many responses: differs from the num-prompts of the INFO_REQUEST (C76)
<kbd_resp_list_count> ::= rb'[\x00-\xff]*' := kbd_resp_count()
# rfc4256 §3.4 SSH_MSG_USERAUTH_INFO_RESPONSE (61): one response per prompt, in the order of the prompts, with the configured value (C74/C77/C78)
<c_ua_info_response> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_info_response>)
# payload of rfc4256 §3.4 SSH_MSG_USERAUTH_INFO_RESPONSE (61): one response per prompt, in the order of the prompts, with the configured value (C74/C77/C78)
<p_c_ua_info_response> ::= b'\x3d' <kbd_resp_list> := unseal_packet(<c_ua_info_response>)
# rfc4256 §3.4 INFO_RESPONSE with one wrong response per prompt
<c_ua_info_response_bad> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_info_response_bad>)
# payload of rfc4256 §3.4 INFO_RESPONSE with one wrong response per prompt
<p_c_ua_info_response_bad> ::= b'\x3d' <kbd_resp_list_bad> := unseal_packet(<c_ua_info_response_bad>)
# rfc4256 §3.4 INFO_RESPONSE whose num-responses differs from num-prompts (the server answers with a failure message, C76)
<c_ua_info_response_count> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_info_response_count>)
# payload of rfc4256 §3.4 INFO_RESPONSE whose num-responses differs from num-prompts (the server answers with a failure message, C76)
<p_c_ua_info_response_count> ::= b'\x3d' <kbd_resp_list_count> := unseal_packet(<c_ua_info_response_count>)
# rfc4252 §5.1 USERAUTH_FAILURE after a request that was not successfully processed: partial success FALSE (C60)
<s_ua_failure_np> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_failure_np>)
# payload of rfc4252 §5.1 USERAUTH_FAILURE after a request that was not successfully processed: partial success FALSE (C60)
<p_s_ua_failure_np> ::= b'\x33' <ua_nl> <bool_false> := unseal_packet(<s_ua_failure_np>)
# ======== sent requests that break a mandatory requirement: each is a nonterminal of its own with its own exchange ========
# rfc4253 §4.2 protoversion 1.5 (not 2.0, C1)
<proto_11> ::= b'1.5'
# rfc4253 §4.2 protoversion 3.0 (not 2.0, C1)
<proto_3> ::= b'3.0'
# rfc4253 §4.2 protoversion 2.1 (not 2.0, C1)
<proto_21> ::= b'2.1'
# rfc4253 §4.2 a protoversion other than 2.0
<proto_bad> ::= <proto_11> | <proto_3> | <proto_21>
# rfc4253 §4.2 identification string whose protoversion is not 2.0 (C1)
<c_ident_bad_proto> ::= b'SSH-' <proto_bad> b'-' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string whose comments are separated by a tab instead of a single SP, so that the softwareversion holds whitespace (C2, C5)
<c_ident_bad_ws> ::= b'SSH-2.0-' <softwareversion> b'\t' <comment_ascii> <ident_crlf>
# rfc4253 §4.2 identification string terminated by LF only (C3)
<c_ident_lf> ::= b'SSH-2.0-' <softwareversion> (b' ' <comment_ascii>)? <ident_lf>
# rfc4253 §4.2 identification string containing the null character (C4)
<c_ident_nul> ::= b'SSH-2.0-' <softwareversion> b'\x00' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string whose softwareversion holds a control character (not printable US-ASCII, C5)
<c_ident_nonprint> ::= b'SSH-2.0-' <softwareversion> rb'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string whose softwareversion contains '-' (C5)
<c_ident_dash> ::= b'SSH-2.0-' <softwareversion> b'-' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string whose softwareversion holds a byte 0x80-0xff (not US-ASCII, C5)
<c_ident_nonascii> ::= b'SSH-2.0-' <softwareversion> rb'[\x80-\xff]' <softwareversion> <ident_crlf>
# rfc4253 §4.2 identification string whose protoversion holds a control character or a byte 0x7f-0xff (not printable US-ASCII, C1, C5)
<c_ident_proto_nonprint> ::= b'SSH-2.' rb'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\xff]' b'-' <softwareversion> <ident_crlf>
# rfc4253 §11.2 IGNORE data of 3 to 5 bytes (the packet is then aligned with a padding of 3..1 bytes)
<ign_bad_pad_data> ::= rb'[\x00-\xff]{3,5}'
# rfc4253 §11.2 IGNORE data string
<ignore_bad_pad> ::= <len> <ign_bad_pad_data>
# rfc4253 §11.2 IGNORE payload
<p_c_ignore_plain_bad_pad> ::= b'\x02' <ignore_bad_pad>
# rfc4253 §11.2 IGNORE payload
<p_c_ignore_plain> ::= b'\x02' <ignore_data>
# rfc4253 §6.2 an IGNORE payload compressed with zlib although compression is not negotiated (C10)
<zlib_bytes> ::= <byte>+ := compressed_ignore()
# rfc4253 §6.2 payload that looks compressed
<p_c_plain_compressed> ::= <zlib_bytes>
# rfc4253 §6.4 a mac field of 20 octets in a packet where the mac algorithm is none (C9, C14)
<fake_mac> ::= rb'[\x00-\xff]{20}'
# rfc4253 §6 packet with random padding of less than 4 bytes (C7)
<c_plain_bad_pad> ::= <pkt_len> <padlen> <p_c_ignore_plain_bad_pad> <padding_tx>
# rfc4253 §6 packet whose length is not a multiple of 8 (C8)
<c_plain_bad_align> ::= <pkt_len> <padlen> <p_c_ignore_plain> <padding_tx>
# rfc4253 §6.4 plaintext packet with a mac field although the mac algorithm is none (C9, C14)
<c_plain_bad_mac> ::= <pkt_len> <padlen> <p_c_ignore_plain> <padding_tx> <fake_mac>
# rfc4253 §6.2 packet with a compressed payload before compression is negotiated (C10)
<c_plain_compressed> ::= <pkt_len> <padlen> <p_c_plain_compressed> <padding_tx>
# rfc4253 §11.2 SSH_MSG_IGNORE received before NEWKEYS
<pp_s_ignore> ::= b'\x02' <pstring>
# rfc4253 §11.2 IGNORE packet received before NEWKEYS
<s_ignore_plain> ::= <pkt_len> <padlen> <pp_s_ignore> <padding_rx>
# rfc4253 §11.3 SSH_MSG_DEBUG received before NEWKEYS
<pp_s_debug> ::= b'\x04' <byte> <pstring> <pstring>
# rfc4253 §11.3 DEBUG packet received before NEWKEYS
<s_debug_plain> ::= <pkt_len> <padlen> <pp_s_debug> <padding_rx>
# rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED received before NEWKEYS
<pp_s_unimplemented> ::= b'\x03' <byte>{4}
# rfc4253 §11.4 UNIMPLEMENTED packet received before NEWKEYS
<s_unimplemented_plain> ::= <pkt_len> <padlen> <pp_s_unimplemented> <padding_rx>
# rfc4253 §11.3 SSH_MSG_DEBUG of the client before the keys are in use
<p_c_debug_plain> ::= b'\x04' <sent_boolean> <debug_msg> b'\x00\x00\x00\x00'
# rfc4253 §11.2 SSH_MSG_IGNORE of the client before the keys are in use (allowed during the key exchange, rfc4253 §7.1)
<c_ignore_plain> ::= <pkt_len> <padlen> <p_c_ignore_plain> <padding_tx>
# rfc4253 §11.3 SSH_MSG_DEBUG of the client before the keys are in use
<c_debug_plain> ::= <pkt_len> <padlen> <p_c_debug_plain> <padding_tx>
# rfc4250 §4.1.2 message numbers 9-19, 22-29 and 35-49 that no message of the transport layer, the algorithm negotiation or the offered key exchange methods uses: unrecognized by the server
<unk_type_kex> ::= rb'[\x09-\x13\x16-\x1d\x23-\x31]'
# rfc4253 §11.4 payload of a message of an unrecognized type sent during the key exchange
<p_c_unknown_kex> ::= <unk_type_kex> <u32>
# rfc4253 §11.4 a message of an unrecognized type (9-19, 22-29, 35-49) before the keys are in use; the server MUST answer SSH_MSG_UNIMPLEMENTED (accepted as <unsol_plain> in the state that follows)
<c_unknown_type_kex> ::= <pkt_len> <padlen> <p_c_unknown_kex> <padding_tx>
# rfc4253 §7.1/§11 messages 1-19 and the unassigned numbers of the key exchange range the client may send during the key exchange (an unrecognized one is answered by UNIMPLEMENTED, accepted in the state that follows, or the server disconnects)
<kex_misc> ::= <Client:c_ignore_plain> | <Client:c_debug_plain> | <Client:c_unknown_type_kex>
# rfc4253 §11 messages the server may send between two exchanges before NEWKEYS
<unsol_plain> ::= <Server:s_ignore_plain> | <Server:s_debug_plain> | <Server:s_unimplemented_plain>
# rfc4253 §11.2 IGNORE data of 7 to 10 bytes (the AES-GCM body is then aligned with a padding of 3..0 bytes)
<ign_bad_enc_data> ::= rb'[\x00-\xff]{7,10}'
# rfc4253 §11.2 IGNORE data string
<ignore_bad_enc> ::= <len> <ign_bad_enc_data>
# rfc5647 §6.3 a tag of 8 octets instead of 16 (C111)
<tag_short> ::= rb'[\x00-\xff]{8}'
# rfc5647 §7.2 AES-GCM packet with random padding of less than 4 octets (C112, C7)
<c_enc_bad_pad> ::= <elen> <ct> <tag> := seal_packet_pad_lt4(<p_c_enc_bad_pad>)
# payload of rfc5647 §7.2 AES-GCM packet with random padding of less than 4 octets (C112, C7)
<p_c_enc_bad_pad> ::= b'\x02' <ignore_bad_enc> := unseal_packet(<c_enc_bad_pad>)
# rfc5647 §7.2 AES-GCM packet whose plaintext is not a multiple of 16 octets (C113, C8)
<c_enc_bad_align> ::= <elen> <ct> <tag> := seal_packet_misaligned(<p_c_enc_bad_align>)
# payload of rfc5647 §7.2 AES-GCM packet whose plaintext is not a multiple of 16 octets (C113, C8)
<p_c_enc_bad_align> ::= b'\x02' <ignore_data> := unseal_packet(<c_enc_bad_align>)
# rfc4253 §6.3 packet whose padding_length, payload and padding are not encrypted (C12)
<c_enc_bad_clear> ::= <elen> <ct> <tag> := seal_packet_clear(<p_c_enc_bad_clear>)
# payload of rfc4253 §6.3 packet whose padding_length, payload and padding are not encrypted (C12)
<p_c_enc_bad_clear> ::= b'\x02' <ignore_data> := unseal_packet(<c_enc_bad_clear>)
# rfc4253 §6.4 packet whose mac is not the AES-GCM tag (C13)
<c_enc_bad_tag> ::= <elen> <ct> <tag> := seal_packet_bad_tag(<p_c_enc_bad_tag>)
# payload of rfc4253 §6.4 packet whose mac is not the AES-GCM tag (C13)
<p_c_enc_bad_tag> ::= b'\x02' <ignore_data> := unseal_packet(<c_enc_bad_tag>)
# rfc5647 §6.3 packet with a tag of 8 octets (C111)
<c_enc_bad_tag_short> ::= <elen> <ct> <tag_short> := seal_packet_tag_short(<p_c_enc_bad_tag_short>)
# payload of rfc5647 §6.3 packet with a tag of 8 octets (C111)
<p_c_enc_bad_tag_short> ::= b'\x02' <ignore_data> := unseal_packet(<c_enc_bad_tag_short>)
# rfc4250 §4.2.1 reason code 0, outside 0x00000001..0xFFFFFFFF (C35)
<dr_zero> ::= b'\x00\x00\x00\x00'
# rfc4253 §11.1 SSH_MSG_DISCONNECT with reason code 0 (C35)
<c_disconnect_zero> ::= <elen> <ct> <tag> := seal_packet(<p_c_disconnect_zero>)
# payload of rfc4253 §11.1 SSH_MSG_DISCONNECT with reason code 0 (C35)
<p_c_disconnect_zero> ::= b'\x01' <dr_zero> <disc_descr> b'\x00\x00\x00\x00' := unseal_packet(<c_disconnect_zero>)
# rfc4250 §4.1.2 message number 192-255 (local extensions: unrecognized by the server)
<unk_type_local> ::= rb'[\xc0-\xff]'
# rfc4250 §4.1.2 message number 128-191 (reserved for client protocols: unrecognized by the server)
<unk_type_reserved> ::= rb'[\x80-\xbf]'
# rfc4250 §4.1.2 message numbers inside the ranges of the layers that no message uses (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127): unrecognized by the server
<unk_type_gap> ::= rb'[\x09-\x13\x16-\x1d\x23-\x31\x36-\x3b\x3e-\x4f\x53-\x59\x65-\x7f]'
# rfc4253 §11.4 a message of an unrecognized type inside the range of a layer (9-19, 22-29, 54-59, 62-79, 83-89, 101-127); the server MUST answer SSH_MSG_UNIMPLEMENTED
<c_unknown_type_gap> ::= <elen> <ct> <tag> := seal_packet(<p_c_unknown_type_gap>)
# payload of rfc4253 §11.4 a message of an unrecognized type inside the range of a layer (9-19, 22-29, 54-59, 62-79, 83-89, 101-127); the server MUST answer SSH_MSG_UNIMPLEMENTED
<p_c_unknown_type_gap> ::= <unk_type_gap> <u32> := unseal_packet(<c_unknown_type_gap>)
# rfc4253 §11.4 a message of an unrecognized type (192-255); the server MUST answer SSH_MSG_UNIMPLEMENTED
<c_unknown_type_local> ::= <elen> <ct> <tag> := seal_packet(<p_c_unknown_type_local>)
# payload of rfc4253 §11.4 a message of an unrecognized type (192-255); the server MUST answer SSH_MSG_UNIMPLEMENTED
<p_c_unknown_type_local> ::= <unk_type_local> <u32> := unseal_packet(<c_unknown_type_local>)
# rfc4253 §11.4 a message of an unrecognized type (128-191); the server MUST answer SSH_MSG_UNIMPLEMENTED
<c_unknown_type_reserved> ::= <elen> <ct> <tag> := seal_packet(<p_c_unknown_type_reserved>)
# payload of rfc4253 §11.4 a message of an unrecognized type (128-191); the server MUST answer SSH_MSG_UNIMPLEMENTED
<p_c_unknown_type_reserved> ::= <unk_type_reserved> <u32> := unseal_packet(<c_unknown_type_reserved>)
# rfc4251 §5 / rfc4252 §5 a user name that is not valid UTF-8 (C51)
<user_nonutf8_text> ::= rb'[\xf8-\xff]{2,4}'
# rfc4252 §5 user name string that is not UTF-8
<user_nonutf8> ::= <len> <user_nonutf8_text>
# rfc4252 §8 a password in an unconverted encoding (not valid UTF-8, C68)
<password_nonutf8_text> ::= rb'[\xe0-\xff]{1,3}'
# rfc4252 §8 password string that is not UTF-8
<password_nonutf8> ::= <len> <password_nonutf8_text>
# rfc4252 §5 USERAUTH_REQUEST header with a user name that is not UTF-8 (C51, C99)
<ua_head_nonutf8> ::= b'\x32' <user_nonutf8> <string_lit_connection>
# rfc4252 §5 USERAUTH_REQUEST (method none) with a user name that is not valid UTF-8 (C51)
<c_ua_nonutf8_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_nonutf8_user>)
# payload of rfc4252 §5 USERAUTH_REQUEST (method none) with a user name that is not valid UTF-8 (C51)
<p_c_ua_nonutf8_user> ::= <ua_head_nonutf8> <meth_none> := unseal_packet(<c_ua_nonutf8_user>)
# rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic with a user name that is not valid UTF-8 (C99)
<c_ua_gssapi_nonutf8_user> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_nonutf8_user>)
# payload of rfc4462 §3.2 USERAUTH_REQUEST gssapi-with-mic with a user name that is not valid UTF-8 (C99)
<p_c_ua_gssapi_nonutf8_user> ::= <ua_head_nonutf8> <meth_gssapi> b'\x00\x00\x00\x01' <gss_oid> := unseal_packet(<c_ua_gssapi_nonutf8_user>)
# rfc4252 §8 USERAUTH_REQUEST password with a password that is not valid UTF-8 (C68)
<c_ua_password_nonutf8> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_nonutf8>)
# payload of rfc4252 §8 USERAUTH_REQUEST password with a password that is not valid UTF-8 (C68)
<p_c_ua_password_nonutf8> ::= <ua_head_valid> <meth_password> <bool_false> <password_nonutf8> := unseal_packet(<c_ua_password_nonutf8>)
# rfc4252 §5 USERAUTH_REQUEST without method name and method-specific fields (C54)
<c_ua_malformed> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_malformed>)
# payload of rfc4252 §5 USERAUTH_REQUEST without method name and method-specific fields (C54)
<p_c_ua_malformed> ::= <ua_head_valid> := unseal_packet(<c_ua_malformed>)
# rfc4462 §4 method name gssapi-keyex
<meth_gssapi_keyex> ::= b'\x00\x00\x00\x0c\x67\x73\x73\x61\x70\x69\x2d\x6b\x65\x79\x65\x78'
# rfc4462 §4 MIC value (arbitrary: no GSS-API key exchange took place)
<mic_text> ::= rb'[\x00-\xff]{8,16}'
# rfc4462 §4 MIC string
<mic_string> ::= <len> <mic_text>
# rfc4462 §4 USERAUTH_REQUEST gssapi-keyex although the key exchange was not GSS-API based (C102)
<c_ua_gssapi_keyex> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_gssapi_keyex>)
# payload of rfc4462 §4 USERAUTH_REQUEST gssapi-keyex although the key exchange was not GSS-API based (C102)
<p_c_ua_gssapi_keyex> ::= <ua_head_valid> <meth_gssapi_keyex> <mic_string> := unseal_packet(<c_ua_gssapi_keyex>)
# rfc4252 §8 USERAUTH_REQUEST password change with a wrong old password (second kind of request)
<c_ua_password_change_bad_old> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_change_bad_old>)
# payload of rfc4252 §8 USERAUTH_REQUEST password change with a wrong old password (second kind of request)
<p_c_ua_password_change_bad_old> ::= <ua_head_valid> <meth_password> <bool_true> <password_bad> <password_bad> := unseal_packet(<c_ua_password_change_bad_old>)
# rfc4254 §5.1 SSH_OPEN_ADMINISTRATIVELY_PROHIBITED = 1
<ocr_admin> ::= b'\x00\x00\x00\x01'
# rfc4254 §5.1 SSH_OPEN_CONNECT_FAILED = 2
<ocr_connect_failed> ::= b'\x00\x00\x00\x02'
# rfc4254 §5.1 SSH_OPEN_RESOURCE_SHORTAGE = 4
<ocr_resource> ::= b'\x00\x00\x00\x04'
# rfc4254 §5.1 reason codes the client sends in OPEN_FAILURE
<ocr_tx> ::= <ocr_admin> | <ocr_connect_failed> | <ocr_unknown_channel_type> | <ocr_resource>
# rfc4254 §5.1 sender channel of the server's CHANNEL_OPEN (recalled)
<chan_srv> ::= <u32> := recall_srv_open_channel()
# rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92): the client refuses a channel the server opened
<c_chan_open_failure> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_open_failure>)
# payload of rfc4254 §5.1 SSH_MSG_CHANNEL_OPEN_FAILURE (92): the client refuses a channel the server opened
<p_c_chan_open_failure> ::= b'\x5c' <chan_srv> <ocr_tx> <disc_descr> <lang_tag_empty> := unseal_packet(<c_chan_open_failure>)
# rfc4254 §5.4 SSH_MSG_CHANNEL_FAILURE (100): reply to a channel request of the server with want reply TRUE
<c_chan_failure> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_failure>)
# payload of rfc4254 §5.4 SSH_MSG_CHANNEL_FAILURE (100): reply to a channel request of the server with want reply TRUE
<p_c_chan_failure> ::= b'\x64' <chan_recip> := unseal_packet(<c_chan_failure>)
# rfc4254 §5.2 WINDOW_ADJUST adding 2^32-1 bytes: the window would exceed 2^32-1 (C81)
<c_chan_window_adjust_overflow> ::= <elen> <ct> <tag> := seal_packet(<p_c_chan_window_adjust_overflow>)
# payload of rfc4254 §5.2 WINDOW_ADJUST adding 2^32-1 bytes: the window would exceed 2^32-1 (C81)
<p_c_chan_window_adjust_overflow> ::= b'\x5d' <chan_recip> b'\xff\xff\xff\xff' := unseal_packet(<c_chan_window_adjust_overflow>)
# rfc4254 §6.3.1 an x11 authentication cookie that is not hexadecimal (C85)
<x11_cookie_bad_text> ::= rb'[g-z]{32}'
# rfc4254 §6.3.1 non-hexadecimal cookie string
<x11_cookie_bad> ::= <len> <x11_cookie_bad_text>
# rfc4254 §6.3.1 x11-req with a cookie that is not hexadecimal (C85)
<c_creq_x11_bad_cookie> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_x11_bad_cookie>)
# payload of rfc4254 §6.3.1 x11-req with a cookie that is not hexadecimal (C85)
<p_c_creq_x11_bad_cookie> ::= <chan_req_head> <req_x11> b'\x01' <sent_boolean> <x11_proto> <x11_cookie_bad> <u32> := unseal_packet(<c_creq_x11_bad_cookie>)
# rfc4254 §6.2 pty-req without the encoded terminal modes (C38)
<c_creq_pty_nomodes> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_pty_nomodes>)
# payload of rfc4254 §6.2 pty-req without the encoded terminal modes (C38)
<p_c_creq_pty_nomodes> ::= <chan_req_head> <req_pty> b'\x01' <term_str> <dim> <dim> <dim> <dim> := unseal_packet(<c_creq_pty_nomodes>)
# rfc4254 §6.5 a subsystem name the server does not have
<subsystem_bad_text> ::= rb'x[a-z]{3,8}'
# rfc4254 §6.5 unknown subsystem name string
<subsystem_bad> ::= <len> <subsystem_bad_text>
# rfc4254 §6.5 subsystem request with a name the server does not have (second kind of request)
<c_creq_subsystem_bad> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_subsystem_bad>)
# payload of rfc4254 §6.5 subsystem request with a name the server does not have (second kind of request)
<p_c_creq_subsystem_bad> ::= <chan_req_head> <req_subsystem> b'\x01' <subsystem_bad> := unseal_packet(<c_creq_subsystem_bad>)
# rfc4254 §5.4 pty request with want reply FALSE (no response)
<c_creq_pty_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_pty_nr>)
# payload of rfc4254 §5.4 pty request with want reply FALSE (no response)
<p_c_creq_pty_nr> ::= <chan_req_head> <req_pty> b'\x00' <term_str> <dim> <dim> <dim> <dim> <tty_modes> := unseal_packet(<c_creq_pty_nr>)
# rfc4254 §5.4 env request with want reply FALSE (no response)
<c_creq_env_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_env_nr>)
# payload of rfc4254 §5.4 env request with want reply FALSE (no response)
<p_c_creq_env_nr> ::= <chan_req_head> <req_env> b'\x00' <env_name> <env_val> := unseal_packet(<c_creq_env_nr>)
# rfc4254 §5.4 shell request with want reply FALSE (no response)
<c_creq_shell_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_shell_nr>)
# payload of rfc4254 §5.4 shell request with want reply FALSE (no response)
<p_c_creq_shell_nr> ::= <chan_req_head> <req_shell> b'\x00' := unseal_packet(<c_creq_shell_nr>)
# rfc4254 §5.4 exec request with want reply FALSE (no response)
<c_creq_exec_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_exec_nr>)
# payload of rfc4254 §5.4 exec request with want reply FALSE (no response)
<p_c_creq_exec_nr> ::= <chan_req_head> <req_exec> b'\x00' <exec_cmd> := unseal_packet(<c_creq_exec_nr>)
# rfc4254 §5.4 subsystem request with want reply FALSE (no response)
<c_creq_subsystem_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_subsystem_nr>)
# payload of rfc4254 §5.4 subsystem request with want reply FALSE (no response)
<p_c_creq_subsystem_nr> ::= <chan_req_head> <req_subsystem> b'\x00' <subsystem_name> := unseal_packet(<c_creq_subsystem_nr>)
# rfc4254 §5.4 x11 request with want reply FALSE (no response)
<c_creq_x11_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_x11_nr>)
# payload of rfc4254 §5.4 x11 request with want reply FALSE (no response)
<p_c_creq_x11_nr> ::= <chan_req_head> <req_x11> b'\x00' <sent_boolean> <x11_proto> <x11_cookie> <u32> := unseal_packet(<c_creq_x11_nr>)
# rfc4254 §5.4 break request with want reply FALSE (no response)
<c_creq_break_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_break_nr>)
# payload of rfc4254 §5.4 break request with want reply FALSE (no response)
<p_c_creq_break_nr> ::= <chan_req_head> <req_break> b'\x00' <break_len> := unseal_packet(<c_creq_break_nr>)
# rfc4254 §5.4 unknown request with want reply FALSE (no response)
<c_creq_unknown_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_creq_unknown_nr>)
# payload of rfc4254 §5.4 unknown request with want reply FALSE (no response)
<p_c_creq_unknown_nr> ::= <chan_req_head> <req_unknown> b'\x00' := unseal_packet(<c_creq_unknown_nr>)
# rfc4254 §7.1 address to bind (special values 'localhost', '0.0.0.0', '::', '::1')
<bind_addr_text_ne6> ::= <ba_loop4> | <ba_localhost> | <ba_any4> | <ba_any6> | <ba_loop6>
# rfc4254 §7.1 address string
<bind_addr6> ::= <len> <bind_addr_text_ne6>
# rfc4254 §7.1 address '' (listen on all protocol families)
<bind_addr_empty> ::= b'\x00\x00\x00\x00'
# rfc4254 §7.1 address to bind, every form
<bind_addr_any> ::= <bind_addr6> | <bind_addr_empty>
# rfc4254 §7.1 tcpip-forward with every address form, want reply TRUE
<c_global_tcpip_forward_any> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_tcpip_forward_any>)
# payload of rfc4254 §7.1 tcpip-forward with every address form, want reply TRUE
<p_c_global_tcpip_forward_any> ::= b'\x50' <grq_tcpip> b'\x01' <bind_addr_any> <bind_port> := unseal_packet(<c_global_tcpip_forward_any>)
# rfc4254 §7.1 tcpip-forward with want reply FALSE (no response)
<c_global_tcpip_forward_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_tcpip_forward_nr>)
# payload of rfc4254 §7.1 tcpip-forward with want reply FALSE (no response)
<p_c_global_tcpip_forward_nr> ::= b'\x50' <grq_tcpip> b'\x00' <bind_addr_any> <bind_port> := unseal_packet(<c_global_tcpip_forward_nr>)
# rfc4254 §7.1 address of the forwarding the session requested (recalled)
<fwd_addr_text> ::= <ascii_text> := recall_fwd_addr()
# rfc4254 §7.1 recalled address string
<fwd_addr> ::= <len> <fwd_addr_text>
# rfc4254 §7.1 port of the forwarding the session requested (recalled; the port the server allocated for port 0)
<fwd_port> ::= <u32> := recall_fwd_port()
# rfc4254 §7.1 cancel-tcpip-forward of the forwarding requested earlier in the session, want reply TRUE
<c_global_cancel_forward> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_cancel_forward>)
# payload of rfc4254 §7.1 cancel-tcpip-forward of the forwarding requested earlier in the session, want reply TRUE
<p_c_global_cancel_forward> ::= b'\x50' <grq_cancel> b'\x01' <fwd_addr> <fwd_port> := unseal_packet(<c_global_cancel_forward>)
# rfc4254 §7.1 cancel-tcpip-forward with want reply FALSE (no response)
<c_global_cancel_forward_nr> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_cancel_forward_nr>)
# payload of rfc4254 §7.1 cancel-tcpip-forward with want reply FALSE (no response)
<p_c_global_cancel_forward_nr> ::= b'\x50' <grq_cancel> b'\x00' <fwd_addr> <fwd_port> := unseal_packet(<c_global_cancel_forward_nr>)
# rfc4254 §7.1 a port nothing was forwarded on (65000)
<unused_port> ::= b'\x00\x00\xfd\xe8'
# rfc4254 §7.1 cancel-tcpip-forward of a forwarding that does not exist (second kind of request)
<c_global_cancel_forward_bad> ::= <elen> <ct> <tag> := seal_packet(<p_c_global_cancel_forward_bad>)
# payload of rfc4254 §7.1 cancel-tcpip-forward of a forwarding that does not exist (second kind of request)
<p_c_global_cancel_forward_bad> ::= b'\x50' <grq_cancel> b'\x01' <bind_addr> <unused_port> := unseal_packet(<c_global_cancel_forward_bad>)
# rfc4252 §9 Ed25519 signature over the session identifier and the hostbased request fields
<hb_sig_value> ::= <byte>{64} := hostbased_signature_value()
# rfc4252 §9 signature blob
<hb_sig_signed> ::= b'\x00\x00\x00\x53\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x40' <hb_sig_value>
# rfc4252 §9 a client host name the server does not have for this host key
<hb_host_bad> ::= b'\x00\x00\x00\x11\x6f\x74\x68\x65\x72\x2e\x66\x61\x6e\x2e\x65\x78\x61\x6d\x70\x6c\x65'
# rfc4252 §9 a client user name that is not the user's name on the client host
<hb_cuser_bad> ::= b'\x00\x00\x00\x06\x6e\x6f\x62\x6f\x64\x79'
# rfc4252 §9 valid signature over the request with the wrong host name
<hb_sig_bad_host_value> ::= <byte>{64} := hostbased_signature_bad_host()
# rfc4252 §9 valid signature over the request with the wrong client user name
<hb_sig_bad_cuser_value> ::= <byte>{64} := hostbased_signature_bad_cuser()
# rfc4252 §9 signature blob
<hb_sig_bad_host> ::= b'\x00\x00\x00\x53\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x40' <hb_sig_bad_host_value>
# rfc4252 §9 signature blob
<hb_sig_bad_cuser> ::= b'\x00\x00\x00\x53\x00\x00\x00\x0b\x73\x73\x68\x2d\x65\x64\x32\x35\x35\x31\x39\x00\x00\x00\x40' <hb_sig_bad_cuser_value>
# rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key and client user name, a wrong client host name (the signature fits the request)
<c_ua_hostbased_bad_host> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_hostbased_bad_host>)
# payload of rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key and client user name, a wrong client host name (the signature fits the request)
<p_c_ua_hostbased_bad_host> ::= <ua_head_valid> <meth_hostbased> <pk_algo_name> <pk_blob> <hb_host_bad> <user_valid> <hb_sig_bad_host> := unseal_packet(<c_ua_hostbased_bad_host>)
# rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key and host name, a wrong client user name (the signature fits the request)
<c_ua_hostbased_bad_cuser> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_hostbased_bad_cuser>)
# payload of rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key and host name, a wrong client user name (the signature fits the request)
<p_c_ua_hostbased_bad_cuser> ::= <ua_head_valid> <meth_hostbased> <pk_algo_name> <pk_blob> <hb_host> <hb_cuser_bad> <hb_sig_bad_cuser> := unseal_packet(<c_ua_hostbased_bad_cuser>)
# rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key, host name and client user name, an invalid signature
<c_ua_hostbased_bad_sig> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_hostbased_bad_sig>)
# payload of rfc4252 §9 USERAUTH_REQUEST hostbased: configured host key, host name and client user name, an invalid signature
<p_c_ua_hostbased_bad_sig> ::= <ua_head_valid> <meth_hostbased> <pk_algo_name> <pk_blob> <hb_host> <user_valid> <pk_sig_bad> := unseal_packet(<c_ua_hostbased_bad_sig>)
# rfc4252 §9 USERAUTH_REQUEST hostbased with the configured host key, host name, client user name and a valid signature
<c_ua_hostbased_valid> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_hostbased_valid>)
# payload of rfc4252 §9 USERAUTH_REQUEST hostbased with the configured host key, host name, client user name and a valid signature
<p_c_ua_hostbased_valid> ::= <ua_head_valid> <meth_hostbased> <pk_algo_name> <pk_blob> <hb_host> <user_valid> <hb_sig_signed> := unseal_packet(<c_ua_hostbased_valid>)
# ======== key re-exchange in an established session, RFC 4253 §9 (ECDH family and finite-field DH; the session identifier and the roles stay) ========
# rfc4253 §9 kex_algorithms of a re-exchange (no extension indicator: rfc8308 §2.1 only the first KEXINIT carries it)
<kex_list_body_re> ::= <kex_list_body>
# rfc4253 §9 kex_algorithms name-list of a re-exchange
<kex_list_re_c> ::= <len> <kex_list_body_re>
# rfc4253 §9 kex_algorithms of a re-exchange offering finite-field DH methods
<kex_list_body_dh_re> ::= <kex_name_dh> (b',' <kex_name_dh>){0,2} b',' <kex_group14_fallback>
# rfc4253 §9 kex_algorithms name-list of a DH re-exchange
<kex_list_dh_re_c> ::= <len> <kex_list_body_dh_re>
# rfc4253 §9 SSH_MSG_KEXINIT starting a re-exchange (ECDH family)
<p_rekey_kexinit> ::= b'\x14' <cookie> <kex_list_re_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 SSH_MSG_KEXINIT starting a re-exchange (finite-field DH)
<p_rekey_kexinit_dh> ::= b'\x14' <cookie> <kex_list_dh_re_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of the client starting a key re-exchange (encrypted)
<c_rekey_kexinit> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit>)
# payload of rfc4253 §9 KEXINIT of the client starting a key re-exchange (encrypted)
<p_c_rekey_kexinit> ::= <p_rekey_kexinit> := unseal_packet(<c_rekey_kexinit>)
# rfc4253 §9 KEXINIT of the client starting a DH key re-exchange (encrypted)
<c_rekey_kexinit_dh> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_dh>)
# payload of rfc4253 §9 KEXINIT of the client starting a DH key re-exchange (encrypted)
<p_c_rekey_kexinit_dh> ::= <p_rekey_kexinit_dh> := unseal_packet(<c_rekey_kexinit_dh>)
# rfc4253 §9 KEXINIT of the server in a key re-exchange (encrypted), first_kex_packet_follows FALSE
<s_rekey_kexinit> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_kexinit>)
# payload of rfc4253 §9 KEXINIT of the server in a key re-exchange (encrypted), first_kex_packet_follows FALSE
<p_s_rekey_kexinit> ::= b'\x14' <rest> := unseal_packet(<s_rekey_kexinit>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_kexinit> are not grammar rules (nearest <p_s_rekey_kexinit>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §9 KEXINIT of the server in a key re-exchange with first_kex_packet_follows TRUE: a guessed packet follows (C29)
<s_rekey_kexinit_t> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_kexinit_t>)
# payload of rfc4253 §9 KEXINIT of the server in a key re-exchange with first_kex_packet_follows TRUE: a guessed packet follows (C29)
<p_s_rekey_kexinit_t> ::= b'\x14' <rest> := unseal_packet(<s_rekey_kexinit_t>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_kexinit_t> are not grammar rules (nearest <p_s_rekey_kexinit_t>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §7 the key exchange packet the server guessed, after its KEXINIT with first_kex_packet_follows TRUE (encrypted)
<s_rekey_guess> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_guess>)
# payload of rfc4253 §7 the key exchange packet the server guessed, after its KEXINIT with first_kex_packet_follows TRUE (encrypted)
<p_s_rekey_guess> ::= rb'[\x1e-\x31]' <rest> := unseal_packet(<s_rekey_guess>)
# rfc4253 §7.1/§9 the server's KEXINIT of a re-exchange: first_kex_packet_follows FALSE alone, TRUE followed by the guessed packet (C29)
<rekey_srv_kexinit> ::= <Server:s_rekey_kexinit> | <Server:s_rekey_kexinit_t> <Server:s_rekey_guess>
# rfc5656 §4 KEX_ECDH_INIT inside a re-exchange (encrypted)
<c_rekey_ecdh_init> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_ecdh_init>)
# payload of rfc5656 §4 KEX_ECDH_INIT inside a re-exchange (encrypted)
<p_c_rekey_ecdh_init> ::= <p_c_ecdh_init> := unseal_packet(<c_rekey_ecdh_init>)
# rfc5656 §4 KEX_ECDH_REPLY inside a re-exchange (encrypted)
<s_rekey_ecdh_reply> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_ecdh_reply>)
# payload of rfc5656 §4 KEX_ECDH_REPLY inside a re-exchange (encrypted)
<p_s_rekey_ecdh_reply> ::= b'\x1f' <rest> := unseal_packet(<s_rekey_ecdh_reply>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_ecdh_reply> are not grammar rules (nearest <p_s_rekey_ecdh_reply>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §8 KEXDH_INIT inside a re-exchange (encrypted)
<c_rekey_dh_init> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange (encrypted)
<p_c_rekey_dh_init> ::= <p_c_dh_init> := unseal_packet(<c_rekey_dh_init>)
# rfc4253 §8 KEXDH_REPLY inside a re-exchange (encrypted)
<s_rekey_dh_reply> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_dh_reply>)
# payload of rfc4253 §8 KEXDH_REPLY inside a re-exchange (encrypted)
<p_s_rekey_dh_reply> ::= b'\x1f' <rest> := unseal_packet(<s_rekey_dh_reply>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_dh_reply> are not grammar rules (nearest <p_s_rekey_dh_reply>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §7.3 NEWKEYS inside a re-exchange (encrypted with the old keys)
<c_rekey_newkeys> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_newkeys>)
# payload of rfc4253 §7.3 NEWKEYS inside a re-exchange (encrypted with the old keys)
<p_c_rekey_newkeys> ::= <p_newkeys> := unseal_packet(<c_rekey_newkeys>)
# rfc4253 §7.3 NEWKEYS of the server inside a re-exchange
<s_rekey_newkeys> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_newkeys>)
# payload of rfc4253 §7.3 NEWKEYS of the server inside a re-exchange
<p_s_rekey_newkeys> ::= b'\x15' := unseal_packet(<s_rekey_newkeys>)
# rfc4253 §7.3: after its own NEWKEYS the server may send any message (new keys) while the client's NEWKEYS is still to come: IGNORE, DEBUG, a CHANNEL_OPEN of a forwarding (AsyncSSH sends its forwarded-tcpip right after NEWKEYS; seen as UNEXPECTED_PARTY in a probe); the client does not answer before its own NEWKEYS, the open stays unanswered
<rekey_srv_extra> ::= <Server:s_ignore> | <Server:s_debug> | <Server:s_chan_open>
# rfc4253 §7.3 each side sends NEWKEYS, order free
<rekey_newkeys> ::= <Server:s_rekey_newkeys> <rekey_srv_extra>* <Client:c_rekey_newkeys> | <Client:c_rekey_newkeys> <Server:s_rekey_newkeys>
# rfc4253 §9 kex_algorithms of a re-exchange offering group exchange only
<kex_list_body_gex_re> ::= <kex_gex256> | <kex_gex1> b',' <kex_gex256>
# rfc4253 §9 kex_algorithms name-list of a group exchange re-exchange
<kex_list_gex_re_c> ::= <len> <kex_list_body_gex_re>
# rfc4253 §9 SSH_MSG_KEXINIT starting a re-exchange (group exchange)
<p_rekey_kexinit_gex> ::= b'\x14' <cookie> <kex_list_gex_re_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of the client starting a group exchange re-exchange (encrypted)
<c_rekey_kexinit_gex> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_gex>)
# payload of rfc4253 §9 KEXINIT of the client starting a group exchange re-exchange (encrypted)
<p_c_rekey_kexinit_gex> ::= <p_rekey_kexinit_gex> := unseal_packet(<c_rekey_kexinit_gex>)
# rfc4419 §3 min, n and max of a re-exchange request: 2048 <= min <= n <= max <= 8192 (RFC 9142 §3.1 forbids smaller moduli)
<gex_triple_rk> ::= b'\x00\x00\x08\x00\x00\x00\x0c\x00\x00\x00\x20\x00' | b'\x00\x00\x08\x00\x00\x00\x10\x00\x00\x00\x10\x00' | b'\x00\x00\x08\x00\x00\x00\x08\x00\x00\x00\x08\x00' | b'\x00\x00\x08\x00\x00\x00\x20\x00\x00\x00\x20\x00' | b'\x00\x00\x10\x00\x00\x00\x18\x00\x00\x00\x20\x00'
# rfc4419 §3 GEX_REQUEST inside a re-exchange (encrypted)
<c_rekey_gex_request> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_request>)
# payload of rfc4419 §3 GEX_REQUEST inside a re-exchange (encrypted)
<p_c_rekey_gex_request> ::= b'\x22' <gex_triple_rk> := unseal_packet(<c_rekey_gex_request>)
# rfc4419 §3 GEX_GROUP inside a re-exchange (encrypted): p and g
<s_rekey_gex_group> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_gex_group>)
# payload of rfc4419 §3 GEX_GROUP inside a re-exchange (encrypted): p and g
<p_s_rekey_gex_group> ::= b'\x1f' <rest> := unseal_packet(<s_rekey_gex_group>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_gex_group> are not grammar rules (nearest <p_s_rekey_gex_group>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4419 §3 GEX_INIT inside a re-exchange (encrypted)
<c_rekey_gex_init> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_init>)
# payload of rfc4419 §3 GEX_INIT inside a re-exchange (encrypted)
<p_c_rekey_gex_init> ::= <p_c_gex_init> := unseal_packet(<c_rekey_gex_init>)
# rfc4419 §3 GEX_REPLY inside a re-exchange (encrypted)
<s_rekey_gex_reply> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_rekey_gex_reply>)
# payload of rfc4419 §3 GEX_REPLY inside a re-exchange (encrypted)
<p_s_rekey_gex_reply> ::= b'\x21' <rest> := unseal_packet(<s_rekey_gex_reply>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_rekey_gex_reply> are not grammar rules (nearest <p_s_rekey_gex_reply>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4253 §7 kex_algorithms whose first name is the guessed method (one the server does not support)
<kex_list_body_guess> ::= <kex_ecmqv> b',' <kex_list_body_re>
# rfc4253 §7 kex_algorithms name-list with a guessed first method
<kex_list_guess_c> ::= <len> <kex_list_body_guess>
# rfc4253 §7 KEXINIT with first_kex_packet_follows TRUE: a guessed key exchange packet follows (C28)
<p_rekey_kexinit_guess> ::= b'\x14' <cookie> <kex_list_guess_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x01' b'\x00\x00\x00\x00'
# rfc4253 §7/§9 KEXINIT of a re-exchange with first_kex_packet_follows TRUE (the guessed packet follows, C28, F39)
<c_rekey_kexinit_guess> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_guess>)
# payload of rfc4253 §7/§9 KEXINIT of a re-exchange with first_kex_packet_follows TRUE (the guessed packet follows, C28, F39)
<p_c_rekey_kexinit_guess> ::= <p_rekey_kexinit_guess> := unseal_packet(<c_rekey_kexinit_guess>)
# rfc4253 §7 the guessed key exchange packet sent right after a KEXINIT with first_kex_packet_follows TRUE (F39); the server MUST ignore it because the guess is wrong
<c_rekey_ecdh_init_guess> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_ecdh_init_guess>)
# payload of rfc4253 §7 the guessed key exchange packet sent right after a KEXINIT with first_kex_packet_follows TRUE (F39); the server MUST ignore it because the guess is wrong
<p_c_rekey_ecdh_init_guess> ::= <p_c_ecdh_init> := unseal_packet(<c_rekey_ecdh_init_guess>)
# rfc4253 §11.1 the client's DISCONNECT at every step of a normal re-exchange is derived in <rekey_abort> (disc_alts): the answers of the server that were on their way when the planned DISCONNECT went out are accepted after it (<rekey_late_ecdh>, <rekey_late_dh>, <rekey_late_gex>), then the close.
# rfc4253 §11.1 the server's answers of an ECDH re-exchange that were on their way when the client's DISCONNECT went out
<rekey_late_ecdh> ::= <rekey_srv_kexinit> | <Server:s_rekey_ecdh_reply> | <Server:s_rekey_newkeys> | <Server:s_ignore> | <Server:s_debug>
# rfc4253 §11.1 the server's answers of a DH re-exchange that were on their way when the client's DISCONNECT went out
<rekey_late_dh> ::= <rekey_srv_kexinit> | <Server:s_rekey_dh_reply> | <Server:s_rekey_newkeys> | <Server:s_ignore> | <Server:s_debug>
# rfc4253 §11.1 the server's answers of a group exchange re-exchange that were on their way when the client's DISCONNECT went out
<rekey_late_gex> ::= <rekey_srv_kexinit> | <Server:s_rekey_gex_group> | <Server:s_rekey_gex_reply> | <Server:s_rekey_newkeys> | <Server:s_ignore> | <Server:s_debug>
# rfc4253 §9 the server starts a re-exchange: its KEXINIT, the client's KEXINIT, the exchange and NEWKEYS
<srv_rekey> ::= <rekey_srv_kexinit> <Client:c_rekey_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> | <rekey_srv_kexinit> <Client:c_rekey_kexinit_dh> <Client:c_rekey_dh_init> <Server:s_rekey_dh_reply> <rekey_newkeys> | <rekey_srv_kexinit> <Client:c_rekey_kexinit_gex> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <Server:s_rekey_gex_reply> <rekey_newkeys>
# rfc4251 §6 a name of 65 characters
<kexn_long> ::= rb'[a-z]{65}'
# rfc4251 §5 name-list with an empty name (C17, C43, C46)
<kexl_bad_empty_name_body> ::= <kex_list_body> b',,curve25519-sha256'
# rfc4251 §5 name-list with an empty name (C17, C43, C46)
<kexl_bad_empty_name> ::= <len> <kexl_bad_empty_name_body>
# rfc4251 §5 name-list with an empty name (C17, C43, C46)
<p_rekey_kexinit_bad_empty_name> ::= b'\x14' <cookie> <kexl_bad_empty_name> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list with an empty name (C17, C43, C46)
<c_rekey_kexinit_bad_empty_name> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_empty_name>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list with an empty name (C17, C43, C46)
<p_c_rekey_kexinit_bad_empty_name> ::= <p_rekey_kexinit_bad_empty_name> := unseal_packet(<c_rekey_kexinit_bad_empty_name>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §5 name-list with an empty name (C17, C43, C46)
<exch_rekey_bad_empty_name> ::= <Client:c_rekey_kexinit_bad_empty_name> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_empty_name> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_empty_name> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_empty_name> <end_enc> | <Client:c_rekey_kexinit_bad_empty_name> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_empty_name> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_empty_name> <Client:c_disconnect>
# rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<kexl_bad_space_body> ::= <kex_list_body> b', ecdh-sha2-nistp256'
# rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<kexl_bad_space> ::= <len> <kexl_bad_space_body>
# rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<p_rekey_kexinit_bad_space> ::= b'\x14' <cookie> <kexl_bad_space> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<c_rekey_kexinit_bad_space> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_space>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<p_c_rekey_kexinit_bad_space> ::= <p_rekey_kexinit_bad_space> := unseal_packet(<c_rekey_kexinit_bad_space>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §5 name-list separated by ', ' so that a name holds a space (C17, C48)
<exch_rekey_bad_space> ::= <Client:c_rekey_kexinit_bad_space> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_space> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_space> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_space> <end_enc> | <Client:c_rekey_kexinit_bad_space> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_space> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_space> <Client:c_disconnect>
# rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<kexl_bad_nonascii_body> ::= <kex_list_body> b'\x2c\x78\xc3\xa9'
# rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<kexl_bad_nonascii> ::= <len> <kexl_bad_nonascii_body>
# rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<p_rekey_kexinit_bad_nonascii> ::= b'\x14' <cookie> <kexl_bad_nonascii> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<c_rekey_kexinit_bad_nonascii> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_nonascii>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<p_c_rekey_kexinit_bad_nonascii> ::= <p_rekey_kexinit_bad_nonascii> := unseal_packet(<c_rekey_kexinit_bad_nonascii>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §5 name-list with a name that is not US-ASCII (C44)
<exch_rekey_bad_nonascii> ::= <Client:c_rekey_kexinit_bad_nonascii> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_nonascii> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_nonascii> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_nonascii> <end_enc> | <Client:c_rekey_kexinit_bad_nonascii> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_nonascii> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_nonascii> <Client:c_disconnect>
# rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<kexl_bad_nul_body> ::= <kex_list_body> b'\x2c\x63\x75\x72\x76\x65\x32\x35\x35\x31\x39\x2d\x73\x68\x61\x32\x35\x36\x00'
# rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<kexl_bad_nul> ::= <len> <kexl_bad_nul_body>
# rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<p_rekey_kexinit_bad_nul> ::= b'\x14' <cookie> <kexl_bad_nul> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<c_rekey_kexinit_bad_nul> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_nul>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<p_c_rekey_kexinit_bad_nul> ::= <p_rekey_kexinit_bad_nul> := unseal_packet(<c_rekey_kexinit_bad_nul>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §5 name-list whose last name is terminated by a null character (C45)
<exch_rekey_bad_nul> ::= <Client:c_rekey_kexinit_bad_nul> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_nul> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_nul> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_nul> <end_enc> | <Client:c_rekey_kexinit_bad_nul> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_nul> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_nul> <Client:c_disconnect>
# rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<kexl_bad_ctl_body> ::= <kex_list_body> b'\x2c\x78\x01\x79'
# rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<kexl_bad_ctl> ::= <len> <kexl_bad_ctl_body>
# rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<p_rekey_kexinit_bad_ctl> ::= b'\x14' <cookie> <kexl_bad_ctl> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<c_rekey_kexinit_bad_ctl> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_ctl>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<p_c_rekey_kexinit_bad_ctl> ::= <p_rekey_kexinit_bad_ctl> := unseal_packet(<c_rekey_kexinit_bad_ctl>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4250 §4.1 / rfc4251 §6 registered name with a control character (C48)
<exch_rekey_bad_ctl> ::= <Client:c_rekey_kexinit_bad_ctl> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_ctl> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_ctl> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_ctl> <end_enc> | <Client:c_rekey_kexinit_bad_ctl> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_ctl> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_ctl> <Client:c_disconnect>
# rfc4251 §6 registered name with DEL (C48)
<kexl_bad_del_body> ::= <kex_list_body> b'\x2c\x78\x7f\x79'
# rfc4251 §6 registered name with DEL (C48)
<kexl_bad_del> ::= <len> <kexl_bad_del_body>
# rfc4251 §6 registered name with DEL (C48)
<p_rekey_kexinit_bad_del> ::= b'\x14' <cookie> <kexl_bad_del> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 registered name with DEL (C48)
<c_rekey_kexinit_bad_del> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_del>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 registered name with DEL (C48)
<p_c_rekey_kexinit_bad_del> ::= <p_rekey_kexinit_bad_del> := unseal_packet(<c_rekey_kexinit_bad_del>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §6 registered name with DEL (C48)
<exch_rekey_bad_del> ::= <Client:c_rekey_kexinit_bad_del> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_del> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_del> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_del> <end_enc> | <Client:c_rekey_kexinit_bad_del> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_del> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_del> <Client:c_disconnect>
# rfc4251 §6 algorithm name of 65 characters (C46)
<kexl_bad_long_body> ::= <kex_list_body> b',' <kexn_long>
# rfc4251 §6 algorithm name of 65 characters (C46)
<kexl_bad_long> ::= <len> <kexl_bad_long_body>
# rfc4251 §6 algorithm name of 65 characters (C46)
<p_rekey_kexinit_bad_long> ::= b'\x14' <cookie> <kexl_bad_long> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 algorithm name of 65 characters (C46)
<c_rekey_kexinit_bad_long> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_long>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 algorithm name of 65 characters (C46)
<p_c_rekey_kexinit_bad_long> ::= <p_rekey_kexinit_bad_long> := unseal_packet(<c_rekey_kexinit_bad_long>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §6 algorithm name of 65 characters (C46)
<exch_rekey_bad_long> ::= <Client:c_rekey_kexinit_bad_long> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_long> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_long> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_long> <end_enc> | <Client:c_rekey_kexinit_bad_long> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_long> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_long> <Client:c_disconnect>
# rfc4251 §6 local name with two '@' (C49)
<kexl_bad_two_at_body> ::= <kex_list_body> b',a@b@example.com'
# rfc4251 §6 local name with two '@' (C49)
<kexl_bad_two_at> ::= <len> <kexl_bad_two_at_body>
# rfc4251 §6 local name with two '@' (C49)
<p_rekey_kexinit_bad_two_at> ::= b'\x14' <cookie> <kexl_bad_two_at> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 local name with two '@' (C49)
<c_rekey_kexinit_bad_two_at> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_two_at>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 local name with two '@' (C49)
<p_c_rekey_kexinit_bad_two_at> ::= <p_rekey_kexinit_bad_two_at> := unseal_packet(<c_rekey_kexinit_bad_two_at>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §6 local name with two '@' (C49)
<exch_rekey_bad_two_at> ::= <Client:c_rekey_kexinit_bad_two_at> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_two_at> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_two_at> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_two_at> <end_enc> | <Client:c_rekey_kexinit_bad_two_at> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_two_at> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_two_at> <Client:c_disconnect>
# rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<kexl_bad_bad_domain_body> ::= <kex_list_body> b',x@bad_domain'
# rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<kexl_bad_bad_domain> ::= <len> <kexl_bad_bad_domain_body>
# rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<p_rekey_kexinit_bad_bad_domain> ::= b'\x14' <cookie> <kexl_bad_bad_domain> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<c_rekey_kexinit_bad_bad_domain> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_bad_domain>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<p_c_rekey_kexinit_bad_bad_domain> ::= <p_rekey_kexinit_bad_bad_domain> := unseal_packet(<c_rekey_kexinit_bad_bad_domain>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc4251 §6 local name whose domain is not a fully qualified domain name (C50)
<exch_rekey_bad_bad_domain> ::= <Client:c_rekey_kexinit_bad_bad_domain> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_bad_domain> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_bad_domain> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_bad_domain> <end_enc> | <Client:c_rekey_kexinit_bad_bad_domain> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_bad_domain> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_bad_domain> <Client:c_disconnect>
# rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<kexl_bad_ext_info_s_body> ::= <kex_list_body> b',ext-info-s'
# rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<kexl_bad_ext_info_s> ::= <len> <kexl_bad_ext_info_s_body>
# rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<p_rekey_kexinit_bad_ext_info_s> ::= b'\x14' <cookie> <kexl_bad_ext_info_s> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange: rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<c_rekey_kexinit_bad_ext_info_s> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_ext_info_s>)
# payload of rfc4253 §9 KEXINIT of a re-exchange: rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<p_c_rekey_kexinit_bad_ext_info_s> ::= <p_rekey_kexinit_bad_ext_info_s> := unseal_packet(<c_rekey_kexinit_bad_ext_info_s>)
# rfc4253 §9 re-exchange whose KEXINIT breaks a requirement: rfc8308 §2.1 the client's kex_algorithms carry the indicator of the server role ext-info-s (C115)
<exch_rekey_bad_ext_info_s> ::= <Client:c_rekey_kexinit_bad_ext_info_s> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_ext_info_s> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_ext_info_s> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_ext_info_s> <end_enc> | <Client:c_rekey_kexinit_bad_ext_info_s> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_ext_info_s> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_ext_info_s> <Client:c_disconnect>
# rfc4253 §7.1 kex_algorithms name-list without a name (C20)
<kexl_bad_empty_list> ::= b'\x00\x00\x00\x00'
# rfc4253 §7.1 KEXINIT with an empty kex_algorithms list (C20)
<p_rekey_kexinit_bad_empty_list> ::= b'\x14' <cookie> <kexl_bad_empty_list> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc4253 §9 KEXINIT of a re-exchange with an empty kex_algorithms list (C20): no common algorithm, both sides MUST disconnect
<c_rekey_kexinit_bad_empty_list> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_empty_list>)
# payload of rfc4253 §9 KEXINIT of a re-exchange with an empty kex_algorithms list (C20): no common algorithm, both sides MUST disconnect
<p_c_rekey_kexinit_bad_empty_list> ::= <p_rekey_kexinit_bad_empty_list> := unseal_packet(<c_rekey_kexinit_bad_empty_list>)
# rfc4253 §7.1 no algorithm can be agreed: the server MUST disconnect
<exch_rekey_bad_empty_list> ::= <Client:c_rekey_kexinit_bad_empty_list> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_empty_list> <end_enc>
# rfc8758 §2 arcfour offered first, then the AES-GCM names
<enc_arcfour_body> ::= b'arcfour,' <enc_name>
# rfc8758 §2 encryption_algorithms offering arcfour
<enc_arcfour_c> ::= <len> <enc_arcfour_body>
# rfc8758 §2 KEXINIT offering the arcfour cipher (C123, F26)
<p_rekey_kexinit_bad_arcfour> ::= b'\x14' <cookie> <kex_list_re_c> <hk_list_c> <enc_arcfour_c> <enc_arcfour_c> <mac_list_c> <mac_list_c> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc8758 §2 KEXINIT of a re-exchange offering arcfour (C123)
<c_rekey_kexinit_bad_arcfour> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_arcfour>)
# payload of rfc8758 §2 KEXINIT of a re-exchange offering arcfour (C123)
<p_c_rekey_kexinit_bad_arcfour> ::= <p_rekey_kexinit_bad_arcfour> := unseal_packet(<c_rekey_kexinit_bad_arcfour>)
# rfc8758 §2 re-exchange whose KEXINIT offers arcfour (the server picks another cipher or disconnects)
<exch_rekey_bad_arcfour> ::= <Client:c_rekey_kexinit_bad_arcfour> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_arcfour> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_arcfour> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_arcfour> <end_enc> | <Client:c_rekey_kexinit_bad_arcfour> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_arcfour> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_arcfour> <Client:c_disconnect>
# rfc5647 §5.1 KEXINIT offering AEAD_AES_128_GCM as MAC but not as cipher (C110)
<p_rekey_kexinit_bad_aead_mac> ::= b'\x14' <cookie> <kex_list_re_c> <hk_list_c> <enc_list_c> <enc_list_c> <mac_list128_c> <mac_list128_c> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc5647 §5.1 KEXINIT of a re-exchange offering AES-GCM as MAC only (C110)
<c_rekey_kexinit_bad_aead_mac> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_aead_mac>)
# payload of rfc5647 §5.1 KEXINIT of a re-exchange offering AES-GCM as MAC only (C110)
<p_c_rekey_kexinit_bad_aead_mac> ::= <p_rekey_kexinit_bad_aead_mac> := unseal_packet(<c_rekey_kexinit_bad_aead_mac>)
# rfc5647 §5.1 re-exchange whose KEXINIT offers AES-GCM as MAC only
<exch_rekey_bad_aead_mac> ::= <Client:c_rekey_kexinit_bad_aead_mac> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_aead_mac> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_aead_mac> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_aead_mac> <end_enc> | <Client:c_rekey_kexinit_bad_aead_mac> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_aead_mac> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_aead_mac> <Client:c_disconnect>
# rfc4253 errata 4533 reserved uint32 other than zero (C30)
<reserved_nonzero> ::= rb'[\x00-\xff]{3}[\x01-\xff]'
# rfc5647 §5.1 KEXINIT offering AEAD_AES_128_GCM as cipher but not as MAC (C109)
<p_rekey_kexinit_bad_aead_cipher> ::= b'\x14' <cookie> <kex_list_re_c> <hk_list_c> <enc_list128_c> <enc_list128_c> <mac_list_c> <mac_list_c> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc5647 §5.1 KEXINIT of a re-exchange offering AEAD_AES_128_GCM as cipher without offering it as MAC (C109)
<c_rekey_kexinit_bad_aead_cipher> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_aead_cipher>)
# payload of rfc5647 §5.1 KEXINIT of a re-exchange offering AEAD_AES_128_GCM as cipher without offering it as MAC (C109)
<p_c_rekey_kexinit_bad_aead_cipher> ::= <p_rekey_kexinit_bad_aead_cipher> := unseal_packet(<c_rekey_kexinit_bad_aead_cipher>)
# rfc5647 §5.1 re-exchange whose KEXINIT offers AEAD_AES_128_GCM as cipher only (MAC lists lack it)
<exch_rekey_bad_aead_cipher> ::= <Client:c_rekey_kexinit_bad_aead_cipher> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_aead_cipher> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_aead_cipher> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_aead_cipher> <end_enc> | <Client:c_rekey_kexinit_bad_aead_cipher> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_aead_cipher> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_aead_cipher> <Client:c_disconnect>
# rfc4253 §7.1 a further KEXINIT during a re-exchange (MUST NOT be sent)
<c_rekey_kexinit_second> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_second>)
# payload of rfc4253 §7.1 a further KEXINIT during a re-exchange (MUST NOT be sent)
<p_c_rekey_kexinit_second> ::= <p_rekey_kexinit> := unseal_packet(<c_rekey_kexinit_second>)
# rfc4253 §7 KEXINIT of a re-exchange with first_kex_packet_follows TRUE that no guessed key exchange packet follows (breaks the MUST that the flag is FALSE if no guessed packet will be sent, C29)
<c_rekey_kexinit_true_noguess> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_true_noguess>)
# payload of rfc4253 §7 KEXINIT of a re-exchange with first_kex_packet_follows TRUE that no guessed key exchange packet follows (breaks the MUST that the flag is FALSE if no guessed packet will be sent, C29)
<p_c_rekey_kexinit_true_noguess> ::= <p_rekey_kexinit_guess> := unseal_packet(<c_rekey_kexinit_true_noguess>)
# rfc4253 §7 first_kex_packet_follows TRUE and no guessed packet: the next packet (the real init) is taken as the guess and dropped by a server that follows the rule, so the init is sent once more (a server that answers the first one is accepted as well; an IGNORE in between hung Dropbear and MINA); every reaction of the spec is accepted (no reaction is mandatory)
<exch_rekey_true_noguess> ::= <Client:c_rekey_kexinit_true_noguess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> (<Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_ecdh_init> (<Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>) | <end_enc> | <Client:c_disconnect>) | <Client:c_rekey_kexinit_true_noguess> <end_enc>
# rfc4253 §7.1 further SSH_MSG_KEXINIT messages MUST NOT be sent once a KEXINIT has been sent: the server MUST NOT take it as part of the exchange; the session ends
<exch_rekey_second_kexinit> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_kexinit_second> (<end_enc> | <Client:c_disconnect>)
# rfc4253 §7.1 first_kex_packet_follows is FALSE but a key exchange packet follows at once (a guessed packet that was not announced, C28): the spec makes no reaction mandatory, so every reply is accepted and the session goes on in the state it leads to: the server ignores or rejects the packet (UNIMPLEMENTED, then the real init is sent, or disconnect/close) or takes it as the normal init (its KEXINIT, the reply, NEWKEYS)
<exch_rekey_unflagged_guess> ::= <Client:c_rekey_kexinit> (<rekey_srv_kexinit> <Client:c_rekey_ecdh_init_guess> (<end_enc> | <Client:c_disconnect> | <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Server:s_unimplemented> (<Client:c_rekey_ecdh_init> (<Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>) | <end_enc> | <Client:c_disconnect>)) | <Client:c_rekey_ecdh_init_guess> <rekey_srv_kexinit>? (<end_enc> | <Client:c_disconnect> | <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Server:s_unimplemented> (<Client:c_rekey_ecdh_init> (<Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>) | <end_enc> | <Client:c_disconnect>)))
# rfc4253 §7.1 KEXINIT whose reserved field is not zero (C30)
<p_rekey_kexinit_bad_reserved> ::= b'\x14' <cookie> <kex_list_re_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' <reserved_nonzero>
# rfc4253 §9 KEXINIT of a re-exchange with a non-zero reserved field (C30)
<c_rekey_kexinit_bad_reserved> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_kexinit_bad_reserved>)
# payload of rfc4253 §9 KEXINIT of a re-exchange with a non-zero reserved field (C30)
<p_c_rekey_kexinit_bad_reserved> ::= <p_rekey_kexinit_bad_reserved> := unseal_packet(<c_rekey_kexinit_bad_reserved>)
# rfc4253 §7.1 re-exchange whose KEXINIT has a non-zero reserved field
<exch_rekey_bad_reserved> ::= <Client:c_rekey_kexinit_bad_reserved> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_bad_reserved> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_bad_reserved> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_bad_reserved> <end_enc> | <Client:c_rekey_kexinit_bad_reserved> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_reserved> <rekey_srv_kexinit> <Client:c_disconnect> | <Client:c_rekey_kexinit_bad_reserved> <Client:c_disconnect>
# rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<qc_bad_len_bytes> ::= <byte>+ := qc_bad_len()
# rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<qc_bad_len> ::= <len> <qc_bad_len_bytes>
# rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<p_c_ecdh_init_bad_len> ::= b'\x1e' <qc_bad_len>
# rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<c_rekey_ecdh_init_bad_len> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_ecdh_init_bad_len>)
# payload of rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<p_c_rekey_ecdh_init_bad_len> ::= <p_c_ecdh_init_bad_len> := unseal_packet(<c_rekey_ecdh_init_bad_len>)
# rfc5656 §4 re-exchange with an invalid Q_C: the key exchange MUST fail. rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<exch_rekey_bad_qc_len> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_len> <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_len> <Client:c_disconnect>
# rfc5656 §4 KEX_ECDH_INIT of the first key exchange with an invalid Q_C: rfc8731 §3 / rfc5656 §4 Q_C of the wrong length for the negotiated curve (C122, C106)
<c_ecdh_init_bad_len> ::= <pkt_len> <padlen> <p_c_ecdh_init_bad_len> <padding_tx>
# rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<qc_bad_off_curve_bytes> ::= <byte>+ := qc_off_curve()
# rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<qc_bad_off_curve> ::= <len> <qc_bad_off_curve_bytes>
# rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<p_c_ecdh_init_bad_off_curve> ::= b'\x1e' <qc_bad_off_curve>
# rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<c_rekey_ecdh_init_bad_off_curve> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_ecdh_init_bad_off_curve>)
# payload of rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<p_c_rekey_ecdh_init_bad_off_curve> ::= <p_c_ecdh_init_bad_off_curve> := unseal_packet(<c_rekey_ecdh_init_bad_off_curve>)
# rfc5656 §4 re-exchange with an invalid Q_C: the key exchange MUST fail. rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<exch_rekey_bad_qc_off_curve> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_off_curve> <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_off_curve> <Client:c_disconnect>
# rfc5656 §4 KEX_ECDH_INIT of the first key exchange with an invalid Q_C: rfc5656 §4 Q_C that is not a point of the negotiated curve (C106)
<c_ecdh_init_bad_off_curve> ::= <pkt_len> <padlen> <p_c_ecdh_init_bad_off_curve> <padding_tx>
# rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<qc_bad_low_order_bytes> ::= <byte>+ := qc_low_order()
# rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<qc_bad_low_order> ::= <len> <qc_bad_low_order_bytes>
# rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<p_c_ecdh_init_bad_low_order> ::= b'\x1e' <qc_bad_low_order>
# rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<c_rekey_ecdh_init_bad_low_order> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_ecdh_init_bad_low_order>)
# payload of rfc5656 §4 KEX_ECDH_INIT inside a re-exchange: rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<p_c_rekey_ecdh_init_bad_low_order> ::= <p_c_ecdh_init_bad_low_order> := unseal_packet(<c_rekey_ecdh_init_bad_low_order>)
# rfc5656 §4 re-exchange with an invalid Q_C: the key exchange MUST fail. rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<exch_rekey_bad_qc_low_order> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_low_order> <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_bad_low_order> <Client:c_disconnect>
# rfc5656 §4 KEX_ECDH_INIT of the first key exchange with an invalid Q_C: rfc8731 §3 Q_C of the all-zero value: the shared secret is zero (C122, F48)
<c_ecdh_init_bad_low_order> ::= <pkt_len> <padlen> <p_c_ecdh_init_bad_low_order> <padding_tx>
# rfc8731 §3 the abort of the curve25519-sha256 / curve448-sha512 key exchange is 'a disconnect (SSH_MSG_DISCONNECT) of the session': the server's DISCONNECT, then the close
<ecdh_abort_strict> ::= <Server:s_disconnect_plain> <Server:s_closed>
# rfc5656 §4 the server closes the connection without a DISCONNECT: a valid abort for the methods whose spec defines no message for it; for curve25519-sha256 and curve448-sha512 it is none (rfc8731 §3)
<ecdh_close_lax> ::= <Server:s_closed>
# TODO: rfc8731 §3 silence of the server after a breaker of the curve25519-sha256 / curve448-sha512 exchange (nearest <ecdh_abort_lax>, <Client:c_disconnect_plain>): only a DISCONNECT is a valid abort for these methods, so the silence alternative would be limited to the other methods by `where forall <x> in <ecdh_silence>: lax_abort_ok(<x>)` on the client's alternative <ecdh_silence> ::= <Client:c_disconnect_plain>. Measured (probe grammar of the c25519 variant with that where, Dropbear, 150 s budget, which closes the connection without a DISCONNECT after the invalid Q_C): the only session of the run did not finish: the driver parsed the close at 45.5 s, found no valid derivation (the close is rejected by lax_abort_ok) and searched for a client message that meets the where until the budget ran out at 152 s (107 s of 150 s; without the where the same session ends within 1 s as a violation), so the median delay of that run is 107 s against the 500 ms limit. The silence alternative therefore stays unguarded (the close, which every tested server does, is guarded by `lax_abort_ok` in <ecdh_close_lax>, which is a where on a message of the server).
# rfc5656 §4 the other methods: the key exchange MUST fail, the spec defines no message for it: the server closes the connection or stays silent (the client then disconnects)
<ecdh_abort_lax> ::= <ecdh_close_lax> | <Client:c_disconnect_plain>
# rfc5656 §4 / rfc8731 §3 reaction of the server to a KEX_ECDH_INIT with an invalid Q_C: for curve25519-sha256 and curve448-sha512 (negotiated, known to the observer) only the DISCONNECT is a valid abort; for the other methods the DISCONNECT, a close or silence
<ecdh_abort> ::= <ecdh_abort_strict> | <ecdh_abort_lax>
# rfc5656 §4 / rfc8731 §3 KEX_ECDH_INIT with an invalid Q_C (wrong length, no point of the curve, low-order value): the key exchange MUST fail; grouped like the other breakers
<ecdh_init_brk> ::= <Client:c_ecdh_init_bad_len> <ecdh_abort> | <Client:c_ecdh_init_bad_off_curve> <ecdh_abort> | <Client:c_ecdh_init_bad_low_order> <ecdh_abort>
# rfc8268 §4 e = 0 (out of range, C33, C90)
<dh_e_string_bad_zero> ::= b'\x00\x00\x00\x00'
# rfc8268 §4 e = 0 (out of range, C33, C90)
<p_c_dh_init_bad_zero> ::= b'\x1e' <dh_e_string_bad_zero>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = 0 (out of range, C33, C90)
<c_rekey_dh_init_bad_zero> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_zero>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = 0 (out of range, C33, C90)
<p_c_rekey_dh_init_bad_zero> ::= <p_c_dh_init_bad_zero> := unseal_packet(<c_rekey_dh_init_bad_zero>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc8268 §4 e = 0 (out of range, C33, C90)
<exch_rekey_bad_e_zero> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_zero> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_zero> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc8268 §4 e = 0 (out of range, C33, C90)
<c_dh_init_bad_zero> ::= <pkt_len> <padlen> <p_c_dh_init_bad_zero> <padding_tx>
# rfc8268 §4 e = 1 (out of range, C33)
<dh_e_string_bad_one> ::= b'\x00\x00\x00\x01\x01'
# rfc8268 §4 e = 1 (out of range, C33)
<p_c_dh_init_bad_one> ::= b'\x1e' <dh_e_string_bad_one>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = 1 (out of range, C33)
<c_rekey_dh_init_bad_one> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_one>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = 1 (out of range, C33)
<p_c_rekey_dh_init_bad_one> ::= <p_c_dh_init_bad_one> := unseal_packet(<c_rekey_dh_init_bad_one>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc8268 §4 e = 1 (out of range, C33)
<exch_rekey_bad_e_one> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_one> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_one> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc8268 §4 e = 1 (out of range, C33)
<c_dh_init_bad_one> ::= <pkt_len> <padlen> <p_c_dh_init_bad_one> <padding_tx>
# rfc8268 §4 e = p-1 (out of range, C33)
<dh_e_bad_pm1_bytes> ::= <byte>+ := dh_e_pm1()
# rfc8268 §4 e = p-1 (out of range, C33)
<dh_e_string_bad_pm1> ::= <len> <dh_e_bad_pm1_bytes>
# rfc8268 §4 e = p-1 (out of range, C33)
<p_c_dh_init_bad_pm1> ::= b'\x1e' <dh_e_string_bad_pm1>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = p-1 (out of range, C33)
<c_rekey_dh_init_bad_pm1> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_pm1>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e = p-1 (out of range, C33)
<p_c_rekey_dh_init_bad_pm1> ::= <p_c_dh_init_bad_pm1> := unseal_packet(<c_rekey_dh_init_bad_pm1>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc8268 §4 e = p-1 (out of range, C33)
<exch_rekey_bad_e_pm1> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_pm1> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_pm1> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc8268 §4 e = p-1 (out of range, C33)
<c_dh_init_bad_pm1> ::= <pkt_len> <padlen> <p_c_dh_init_bad_pm1> <padding_tx>
# rfc8268 §4 e larger than p (out of range, C33, C90)
<dh_e_bad_ge_p_bytes> ::= <byte>+ := dh_e_ge_p()
# rfc8268 §4 e larger than p (out of range, C33, C90)
<dh_e_string_bad_ge_p> ::= <len> <dh_e_bad_ge_p_bytes>
# rfc8268 §4 e larger than p (out of range, C33, C90)
<p_c_dh_init_bad_ge_p> ::= b'\x1e' <dh_e_string_bad_ge_p>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e larger than p (out of range, C33, C90)
<c_rekey_dh_init_bad_ge_p> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_ge_p>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc8268 §4 e larger than p (out of range, C33, C90)
<p_c_rekey_dh_init_bad_ge_p> ::= <p_c_dh_init_bad_ge_p> := unseal_packet(<c_rekey_dh_init_bad_ge_p>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc8268 §4 e larger than p (out of range, C33, C90)
<exch_rekey_bad_e_ge_p> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_ge_p> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_ge_p> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc8268 §4 e larger than p (out of range, C33, C90)
<c_dh_init_bad_ge_p> ::= <pkt_len> <padlen> <p_c_dh_init_bad_ge_p> <padding_tx>
# rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<dh_e_string_bad_zero_nonmin> ::= b'\x00\x00\x00\x01\x00'
# rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<p_c_dh_init_bad_zero_nonmin> ::= b'\x1e' <dh_e_string_bad_zero_nonmin>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<c_rekey_dh_init_bad_zero_nonmin> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_zero_nonmin>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<p_c_rekey_dh_init_bad_zero_nonmin> ::= <p_c_dh_init_bad_zero_nonmin> := unseal_packet(<c_rekey_dh_init_bad_zero_nonmin>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<exch_rekey_bad_e_zero_nonmin> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_zero_nonmin> <Server:s_rekey_dh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_zero_nonmin> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_zero_nonmin> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc4251 §5 zero encoded as a string with one 0x00 byte instead of zero bytes (C42)
<c_dh_init_bad_zero_nonmin> ::= <pkt_len> <padlen> <p_c_dh_init_bad_zero_nonmin> <padding_tx>
# rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<dh_e_bad_extra_zero_bytes> ::= <byte>+ := dh_e_extra_zero()
# rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<dh_e_string_bad_extra_zero> ::= <len> <dh_e_bad_extra_zero_bytes>
# rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<p_c_dh_init_bad_extra_zero> ::= b'\x1e' <dh_e_string_bad_extra_zero>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<c_rekey_dh_init_bad_extra_zero> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_extra_zero>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<p_c_rekey_dh_init_bad_extra_zero> ::= <p_c_dh_init_bad_extra_zero> := unseal_packet(<c_rekey_dh_init_bad_extra_zero>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<exch_rekey_bad_e_extra_zero> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_extra_zero> <Server:s_rekey_dh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_extra_zero> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_extra_zero> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc4251 §5 e with an unnecessary leading 0x00 byte (C41)
<c_dh_init_bad_extra_zero> ::= <pkt_len> <padlen> <p_c_dh_init_bad_extra_zero> <padding_tx>
# rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<dh_e_bad_msb_set_bytes> ::= <byte>+ := dh_e_msb_set()
# rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<dh_e_string_bad_msb_set> ::= <len> <dh_e_bad_msb_set_bytes>
# rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<p_c_dh_init_bad_msb_set> ::= b'\x1e' <dh_e_string_bad_msb_set>
# rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<c_rekey_dh_init_bad_msb_set> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_dh_init_bad_msb_set>)
# payload of rfc4253 §8 KEXDH_INIT inside a re-exchange: rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<p_c_rekey_dh_init_bad_msb_set> ::= <p_c_dh_init_bad_msb_set> := unseal_packet(<c_rekey_dh_init_bad_msb_set>)
# rfc4253 §8 re-exchange with an e that breaks a requirement: rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<exch_rekey_bad_e_msb_set> ::= <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_msb_set> <Server:s_rekey_dh_reply> <rekey_newkeys> <state_conn> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_msb_set> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init_bad_msb_set> <Client:c_disconnect>
# rfc4253 §8 KEXDH_INIT of the first key exchange with an e that breaks a requirement: rfc4251 §5 e whose most significant bit is set without a leading zero byte (C40)
<c_dh_init_bad_msb_set> ::= <pkt_len> <padlen> <p_c_dh_init_bad_msb_set> <padding_tx>
# rfc4253 §8 / rfc8268 §4 KEXDH_INIT with e outside 1 < e < p-1 or with an e that breaks the mpint rules of rfc4251 §5: the key exchange MUST fail for out-of-range values (disconnect); a server that is lenient about the mpint encoding answers (the exchange then goes on); grouped like the other breakers
<dh_init_brk> ::= <Client:c_dh_init_bad_zero> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_dh_init_bad_one> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_dh_init_bad_pm1> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_dh_init_bad_ge_p> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_dh_init_bad_zero_nonmin> (<end_plain> | <Client:c_disconnect_plain> | <Server:s_dh_reply> <newkeys_state> | <dh_f_zero_end>) | <Client:c_dh_init_bad_extra_zero> (<end_plain> | <Client:c_disconnect_plain> | <Server:s_dh_reply> <newkeys_state> | <dh_f_zero_end>) | <Client:c_dh_init_bad_msb_set> (<end_plain> | <Client:c_disconnect_plain> | <Server:s_dh_reply> <newkeys_state> | <dh_f_zero_end>)  # [PFB-SSH-T1] see README.md
# rfc4253 §7.1 KEX_DH_GEX_REQUEST sent after a KEXINIT that negotiated an ECDH method (C22)
<c_rekey_wrong_init> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_wrong_init>)
# payload of rfc4253 §7.1 KEX_DH_GEX_REQUEST sent after a KEXINIT that negotiated an ECDH method (C22)
<p_c_rekey_wrong_init> ::= <p_c_gex_request> := unseal_packet(<c_rekey_wrong_init>)
# rfc4253 §7.1 the client's key exchange packet is not the one of the negotiated method: the server rejects it or answers UNIMPLEMENTED
<exch_rekey_wrong_method> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_wrong_init> (<Server:s_unimplemented> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §7.1 SERVICE_REQUEST between KEXINIT and NEWKEYS (MUST NOT be sent, F77)
<exch_rekey_bad_service> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit>? <Client:c_service_request_userauth> (<Server:s_unimplemented> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §7.1 a message of the authentication layer between KEXINIT and NEWKEYS (only messages 1-49 are allowed, F80)
<exch_rekey_bad_layer> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit>? <Client:c_ua_none> (<Server:s_unimplemented> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §11.4 a message of an unrecognized type of the transport range (9-19, 22-29, 35-49) after the client's KEXINIT of a re-exchange; the server MUST answer SSH_MSG_UNIMPLEMENTED
<c_unknown_type_kexwin> ::= <elen> <ct> <tag> := seal_packet(<p_c_unknown_type_kexwin>)
# payload of rfc4253 §11.4 a message of an unrecognized type of the transport range (9-19, 22-29, 35-49) after the client's KEXINIT of a re-exchange; the server MUST answer SSH_MSG_UNIMPLEMENTED
<p_c_unknown_type_kexwin> ::= <unk_type_kex> <u32> := unseal_packet(<c_unknown_type_kexwin>)
# rfc4253 §11.4 an unrecognized message type during a re-exchange (F76): UNIMPLEMENTED, the re-exchange goes on; or the server disconnects
<exch_rekey_unknown_type> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit>? <Client:c_unknown_type_kexwin> (<Server:s_unimplemented> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §7.1 a message of the connection layer (CHANNEL_OPEN) between KEXINIT and NEWKEYS (only messages 1-49 are allowed, F80)
<exch_rekey_bad_layer_conn> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit>? <Client:c_chan_open_session> (<Server:s_unimplemented> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> <state_conn> | <end_enc> | <Client:c_disconnect>)
# ======== states of the session ========
# An exchange = one request of the client with each class of reply that selects the next state.
# rfc4253 §4 start of a connection
<start> ::= <session>
# rfc4253 §4.2 lines of text before the server's identification string (they never begin with 'SSH-'; the client MUST be able to process them; AsyncSSH of the test setup sends one: servers/asyncssh/server.py, Apache MINA SSHD sends one after a rejected client identification, see <hello2_bad>), then the server's identification string: protoversion 2.0 or 1.99 (the session goes on), or another 1.x protoversion (rfc4253 §5.2: the client closes the connection)
<session> ::= <Server:s_pre_line>* (<Server:s_ident> <hello2> | <Server:s_ident_old> <Client:c_disconnect_plain>)
# rfc4253 §4.2 the client's identification string breaks a requirement: protoversion not 2.0, tab instead of SP, LF only, NUL, '-' in the softwareversion, a control character in the softwareversion
<c_ident_bad> ::= <c_ident_bad_proto> | <c_ident_bad_ws> | <c_ident_lf> | <c_ident_nul> | <c_ident_dash> | <c_ident_nonprint> | <c_ident_nonascii> | <c_ident_proto_nonprint>
# rfc4253 §4.2 the client's identification string breaks a requirement; a server that tolerates it sends (or has sent) its KEXINIT and the session goes on with the client's KEXINIT; a server that rejects it closes the connection, possibly after a line of text; when the server stays silent the client disconnects
<hello2_bad> ::= <skx> <Client:c_ident_bad> (<hello3_ok> | <Server:s_pre_line>? (<end_plain> | <Client:c_disconnect_plain>)) | <Client:c_ident_bad> <skx> (<hello3_ok> | <Server:s_pre_line>? (<end_plain> | <Client:c_disconnect_plain>)) | <Client:c_ident_bad> <Server:s_pre_line>? (<end_plain> | <Client:c_disconnect_plain>)
# rfc4253 §4.2 the client's identification string breaks a requirement (grouped, so that most sessions go on with a valid identification)
<hello2_brk> ::= <hello2_bad>
# rfc4253 §4.2/§7.1 identification strings; each side sends its KEXINIT after its identification string, the order between the sides is free: Dropbear sends its KEXINIT first (<skx>), MINA and AsyncSSH after the client's identification string (<skx>); a server message that arrives while the client was planned to speak is no refusal of a step (Fandango's guide tracker), so one grammar serves both orders
<hello2> ::= <skx> <Client:c_ident> <hello3> | <Client:c_ident> <skx> <hello3> | <skx> <Client:c_ident_c> <hello3> | <Client:c_ident_c> <skx> <hello3> | <hello2_brk>
# rfc4253 §7.1 payload of a connection-layer message (CHANNEL_OPEN, 90) sent between KEXINIT and NEWKEYS
<p_c_plain_bad_layer> ::= b'\x5a' <ct_session> <u32> <u32> <u32>
# rfc4253 §7.1 a connection-layer message between the client's KEXINIT and NEWKEYS: 'MUST NOT send any messages other than' the transport, algorithm negotiation and key exchange ranges (F80)
<c_plain_bad_layer> ::= <pkt_len> <padlen> <p_c_plain_bad_layer> <padding_tx>
# rfc4253 §7.1 'Once a party has sent a SSH_MSG_KEXINIT message for key exchange or re-exchange, until it has sent a SSH_MSG_NEWKEYS message, it MUST NOT send any messages other than': a connection-layer message (CHANNEL_OPEN) after the client's own KEXINIT (F80); the server answers UNIMPLEMENTED, ignores it or disconnects
<exch_kexinit_bad_layer> ::= <Client:c_kexinit> <Client:c_plain_bad_layer> (<Server:s_unimplemented_plain> <exch_kex_ecdh_after> | <exch_kex_ecdh_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc4253 §6 / §7.1 the client's first packet breaks a packet or layer requirement (grouped)
<hello3_brk> ::= <exch_plain_bad_pad> | <exch_plain_bad_align> | <exch_plain_bad_mac> | <exch_plain_compressed> | <exch_plain_bad_layer> | <exch_kexinit_bad_layer>
# rfc4253 §7.1 the client sends its KEXINIT (or a packet that breaks the packet requirements first)
<hello3> ::= <Client:c_kexinit> <kex_state> | <Client:c_kexinit_dh> <kex_state_dh> | <Client:c_kexinit_gex> <kex_state_gex> | <hello3_brk> | <hello3_feat> | <kex_misc> <hello3_misc> | <Client:c_disconnect_plain>
# rfc4253 §11 after a message of the client before its KEXINIT (IGNORE, DEBUG, an unrecognized type): the server answers UNIMPLEMENTED or disconnects, or does not answer (the state goes on)
<hello3_misc> ::= <unsol_plain>* (<hello3> | <end_plain>)
# rfc4253 §7.1 the client sends its KEXINIT
<hello3_ok> ::= <Client:c_kexinit> <kex_state> | <Client:c_kexinit_dh> <kex_state_dh> | <Client:c_kexinit_gex> <kex_state_gex>
# rfc5656 §4 ECDH key exchange after a packet that broke the packet requirements: a server that lost the framing stays silent, the client then disconnects (rfc4253 §6 defines no reaction)
<exch_kex_ecdh_after> ::= <Client:c_ecdh_init> (<Server:s_ecdh_reply> <newkeys_state> | <end_plain> | <Client:c_disconnect_plain>)
# rfc4253 §7.1 the client's KEXINIT and the ECDH exchange after a packet that broke the packet requirements (one key exchange method, so that a server that lost the framing stays silent at one place: the INIT)
<hello3_after> ::= <Client:c_kexinit> (<exch_kex_ecdh_after> | <end_plain>)
# rfc4253 §6 packet breaking a packet requirement (the framing by packet_length is intact): the server disconnects, or answers UNIMPLEMENTED and the session goes on with the client's KEXINIT, or it ignores the packet and stays silent (the session goes on with the client's KEXINIT), or it stays silent and does not read on (the client disconnects)
<exch_plain_bad_pad> ::= <Client:c_plain_bad_pad> (<Server:s_unimplemented_plain> <hello3_after> | <hello3_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc4253 §6 packet breaking a packet requirement (the framing by packet_length is intact): the server disconnects, or answers UNIMPLEMENTED and the session goes on with the client's KEXINIT, or it ignores the packet and stays silent (the session goes on with the client's KEXINIT), or it stays silent and does not read on (the client disconnects)
<exch_plain_bad_align> ::= <Client:c_plain_bad_align> (<Server:s_unimplemented_plain> <hello3_after> | <hello3_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc4253 §6 packet breaking a packet requirement (the framing by packet_length is intact): the server disconnects, or answers UNIMPLEMENTED and the session goes on with the client's KEXINIT, or it ignores the packet and stays silent (the session goes on with the client's KEXINIT), or it stays silent and does not read on (the client disconnects)
<exch_plain_bad_mac> ::= <Client:c_plain_bad_mac> (<Server:s_unimplemented_plain> <hello3_after> | <hello3_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc4253 §7.1 a connection-layer message (CHANNEL_OPEN) in the key exchange phase of the initial exchange, after the server's KEXINIT: 'MUST NOT send any messages other than' the transport, algorithm negotiation and key exchange ranges (F80); the server answers UNIMPLEMENTED, ignores it or disconnects
<exch_plain_bad_layer> ::= <Client:c_plain_bad_layer> (<Server:s_unimplemented_plain> <hello3_after> | <hello3_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc4253 §6.2 packet with a compressed payload before compression is negotiated: the type of the payload is unrecognized (UNIMPLEMENTED) or the server disconnects
<exch_plain_compressed> ::= <Client:c_plain_compressed> (<Server:s_unimplemented_plain> <hello3_after> | <hello3_after> | <Server:s_unimplemented_plain>? (<end_plain> | <Client:c_disconnect_plain>))
# rfc5656 §4 ECDH key exchange with Q_C as a compressed point: a server that does not decode compressed points disconnects (the spec makes no reaction mandatory)
<exch_kex_ecdh_comp> ::= <Client:c_ecdh_init_comp> (<Server:s_ecdh_reply> <newkeys_state> | <end_plain> | <Client:c_disconnect_plain>)
# rfc4253 §7.1 the exchange method runs or the negotiation fails and the server disconnects
<kex_state> ::= <unsol_plain>* (<exch_kex_ecdh> | <exch_kex_ecdh_comp> | <kex_misc> <kex_state> | <ecdh_init_brk> | <kex_second> | <Client:c_disconnect_plain> | <end_plain>)
# rfc5656 §4 ECDH key exchange: INIT then REPLY (or the server refuses and disconnects)
<exch_kex_ecdh> ::= <Client:c_ecdh_init> <Server:s_ecdh_reply> <newkeys_state> | <Client:c_ecdh_init> <end_plain>
# rfc4253 §8 DH key exchange runs or the negotiation fails and the server disconnects
<kex_state_dh> ::= <unsol_plain>* (<exch_kex_dh> | <kex_misc> <kex_state_dh> | <dh_init_brk> | <kex_second> | <Client:c_disconnect_plain> | <end_plain>)
# rfc4253 §8 DH key exchange: KEXDH_INIT then KEXDH_REPLY (or the server refuses and disconnects)
<exch_kex_dh> ::= <Client:c_dh_init> <Server:s_dh_reply> <newkeys_state> | <Client:c_dh_init> <end_plain> | <Client:c_dh_init> <dh_f_zero_end>  # [PFB-SSH-T1] see README.md
# rfc4419 §3 group exchange runs or the negotiation fails and the server disconnects
<kex_state_gex> ::= <unsol_plain>* (<exch_kex_gex> | <exch_kex_gex_old> | <kex_misc> <kex_state_gex> | <kex_second> | <Client:c_disconnect_plain> | <end_plain>)
# rfc4419 §3 GEX_REQUEST: the server returns a group or refuses
<exch_kex_gex> ::= <Client:c_gex_request> <Server:s_gex_group> <gex_init_state> | <Client:c_gex_request> <end_plain>
# rfc4419 §5 GEX_REQUEST_OLD: the server returns a group or refuses
<exch_kex_gex_old> ::= <Client:c_gex_request_old> <Server:s_gex_group> <gex_init_state> | <Client:c_gex_request_old> <end_plain>
# rfc4419 §3 e = 0 (outside [1, p-1], C90)
<gex_e_string_bad_zero> ::= b'\x00\x00\x00\x00'
# rfc4419 §3 e = 0 (outside [1, p-1], C90)
<p_c_gex_init_bad_zero> ::= b'\x20' <gex_e_string_bad_zero>
# rfc4419 §3 GEX_INIT with a value of e that breaks a requirement: rfc4419 §3 e = 0 (outside [1, p-1], C90)
<c_gex_init_bad_zero> ::= <pkt_len> <padlen> <p_c_gex_init_bad_zero> <padding_tx>
# rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<gex_e_bad_one_less_bytes> ::= <byte>+ := gex_e_zero_nonminimal()
# rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<gex_e_string_bad_one_less> ::= <len> <gex_e_bad_one_less_bytes>
# rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<p_c_gex_init_bad_one_less> ::= b'\x20' <gex_e_string_bad_one_less>
# rfc4419 §3 GEX_INIT with a value of e that breaks a requirement: rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<c_gex_init_bad_one_less> ::= <pkt_len> <padlen> <p_c_gex_init_bad_one_less> <padding_tx>
# rfc4419 §3 e = p-1 of the group the server sent (C90)
<gex_e_bad_pm1_bytes> ::= <byte>+ := gex_e_pm1()
# rfc4419 §3 e = p-1 of the group the server sent (C90)
<gex_e_string_bad_pm1> ::= <len> <gex_e_bad_pm1_bytes>
# rfc4419 §3 e = p-1 of the group the server sent (C90)
<p_c_gex_init_bad_pm1> ::= b'\x20' <gex_e_string_bad_pm1>
# rfc4419 §3 GEX_INIT with a value of e that breaks a requirement: rfc4419 §3 e = p-1 of the group the server sent (C90)
<c_gex_init_bad_pm1> ::= <pkt_len> <padlen> <p_c_gex_init_bad_pm1> <padding_tx>
# rfc4419 §3 e larger than p of the group the server sent (C90)
<gex_e_bad_ge_p_bytes> ::= <byte>+ := gex_e_ge_p()
# rfc4419 §3 e larger than p of the group the server sent (C90)
<gex_e_string_bad_ge_p> ::= <len> <gex_e_bad_ge_p_bytes>
# rfc4419 §3 e larger than p of the group the server sent (C90)
<p_c_gex_init_bad_ge_p> ::= b'\x20' <gex_e_string_bad_ge_p>
# rfc4419 §3 GEX_INIT with a value of e that breaks a requirement: rfc4419 §3 e larger than p of the group the server sent (C90)
<c_gex_init_bad_ge_p> ::= <pkt_len> <padlen> <p_c_gex_init_bad_ge_p> <padding_tx>
# rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e = 0 (outside [1, p-1], C90)
<c_rekey_gex_init_bad_zero> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_init_bad_zero>)
# payload of rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e = 0 (outside [1, p-1], C90)
<p_c_rekey_gex_init_bad_zero> ::= <p_c_gex_init_bad_zero> := unseal_packet(<c_rekey_gex_init_bad_zero>)
# rfc4419 §3 GEX_INIT inside a re-exchange: rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<c_rekey_gex_init_bad_one_less> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_init_bad_one_less>)
# payload of rfc4419 §3 GEX_INIT inside a re-exchange: rfc4251 §5 e = 0 encoded as one 0x00 byte (C42)
<p_c_rekey_gex_init_bad_one_less> ::= <p_c_gex_init_bad_one_less> := unseal_packet(<c_rekey_gex_init_bad_one_less>)
# rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e = p-1 of the group the server sent (C90)
<c_rekey_gex_init_bad_pm1> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_init_bad_pm1>)
# payload of rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e = p-1 of the group the server sent (C90)
<p_c_rekey_gex_init_bad_pm1> ::= <p_c_gex_init_bad_pm1> := unseal_packet(<c_rekey_gex_init_bad_pm1>)
# rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e larger than p of the group the server sent (C90)
<c_rekey_gex_init_bad_ge_p> ::= <elen> <ct> <tag> := seal_packet(<p_c_rekey_gex_init_bad_ge_p>)
# payload of rfc4419 §3 GEX_INIT inside a re-exchange: rfc4419 §3 e larger than p of the group the server sent (C90)
<p_c_rekey_gex_init_bad_ge_p> ::= <p_c_gex_init_bad_ge_p> := unseal_packet(<c_rekey_gex_init_bad_ge_p>)
# rfc4419 §3 GEX_INIT with e outside [1, p-1] (or a badly encoded e) inside a re-exchange: the key exchange MUST fail; the server disconnects (a silent server is disconnected by the client; Dropbear has no group exchange and ends the connection earlier, which <end_enc> accepts)
<exch_rekey_gex_bad_e> ::= <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init_bad_zero> (<end_enc> | <Client:c_disconnect>) | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init_bad_one_less> (<end_enc> | <Client:c_disconnect>) | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init_bad_pm1> (<end_enc> | <Client:c_disconnect>) | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init_bad_ge_p> (<end_enc> | <Client:c_disconnect>)
# rfc4419 §3 GEX_INIT with e outside [1, p-1] (or a badly encoded e): the key exchange MUST fail (the server disconnects; a silent server is disconnected by the client); grouped like the other breakers
<gex_init_brk> ::= <Client:c_gex_init_bad_zero> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_gex_init_bad_one_less> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_gex_init_bad_pm1> (<end_plain> | <Client:c_disconnect_plain>) | <Client:c_gex_init_bad_ge_p> (<end_plain> | <Client:c_disconnect_plain>)
# rfc4419 §3 GEX_INIT then GEX_REPLY (or the server refuses); also the GEX_INIT breakers
<gex_init_state> ::= <unsol_plain>* (<Client:c_gex_init> <Server:s_gex_reply> <newkeys_state> | <Client:c_gex_init> <end_plain> | <gex_init_brk> | <kex_misc> <gex_init_state> | <Client:c_disconnect_plain>)
# ======== first key exchange: guessed packet (rfc4253 §7: first_kex_packet_follows), ECMQV (rfc5656 §5), indicators of the wrong role (rfc8308 §2.1/§2.2), a further KEXINIT (rfc4253 §7.1) ========
# rfc4253 §7 kex_algorithms whose first name is the method the guessed packet belongs to (a right guess when the server prefers it too)
<kex_list_body_right> ::= <kex_curve25519> b',' <kex_list_body>
# rfc4253 §7 kex_algorithms name-list with a guessed first method
<kex_list_right_c> ::= <len> <kex_list_body_right>
# rfc4253 §7 server_host_key_algorithms whose first name is ssh-ed25519 (the guessed host key algorithm)
<hk_list_body_right> ::= <hk_ed25519> b',' <hk_fallback>
# rfc4253 §7 server_host_key_algorithms name-list with a guessed first algorithm
<hk_list_right_c> ::= <len> <hk_list_body_right>
# rfc4253 §7 SSH_MSG_KEXINIT with first_kex_packet_follows TRUE: the first kex name (ecmqv-sha2) is a method no tested server supports, so the guess is wrong and the server MUST ignore the guessed packet (C28)
<p_c_kexinit_guess_wrong> ::= b'\x14' <cookie> <kex_list_guess_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x01' b'\x00\x00\x00\x00'
# rfc4253 §7.1/§6 KEXINIT packet sent with first_kex_packet_follows TRUE (wrong guess)
<c_kexinit_guess_wrong> ::= <pkt_len> <padlen> <p_c_kexinit_guess_wrong> <padding_tx>
# rfc4253 §7 SSH_MSG_KEXINIT with first_kex_packet_follows TRUE and curve25519-sha256 / ssh-ed25519 first: right when the server prefers the same methods (the server then uses the guessed packet), wrong otherwise (the server ignores it)
<p_c_kexinit_guess_right> ::= b'\x14' <cookie> <kex_list_right_c> <hk_list_right_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x01' b'\x00\x00\x00\x00'
# rfc4253 §7.1/§6 KEXINIT packet sent with first_kex_packet_follows TRUE (guess that is right when the server prefers the same methods)
<c_kexinit_guess_right> ::= <pkt_len> <padlen> <p_c_kexinit_guess_right> <padding_tx>
# rfc4253 §7 KEXINIT with first_kex_packet_follows TRUE that no guessed key exchange packet follows (breaks the MUST that the flag is FALSE if no guessed packet will be sent, C29)
<c_kexinit_true_noguess> ::= <pkt_len> <padlen> <p_c_kexinit_guess_wrong> <padding_tx>
# rfc4253 §7 the guessed key exchange packet (KEX_ECDH_INIT) sent right after a KEXINIT with first_kex_packet_follows TRUE
<c_ecdh_init_guess> ::= <pkt_len> <padlen> <p_c_ecdh_init> <padding_tx>
# rfc4253 §7.1 a further KEXINIT during the key exchange (MUST NOT be sent, F3)
<c_kexinit_second> ::= <pkt_len> <padlen> <p_c_kexinit> <padding_tx>
# rfc8308 §2.1 kex_algorithms that carry the indicator of the server role ext-info-s first: the parties MUST disconnect if an indicator ends up negotiated as the key exchange method (rfc8308 §2.2)
<kex_list_body_xinfo> ::= b'ext-info-s,' <kex_list_body>
# rfc8308 §2.1 kex_algorithms name-list with ext-info-s first
<kex_list_xinfo_c> ::= <len> <kex_list_body_xinfo>
# rfc8308 §2.1 SSH_MSG_KEXINIT of the client whose kex_algorithms begin with ext-info-s (an incorrect indicator name for its role)
<p_c_kexinit_xinfo> ::= b'\x14' <cookie> <kex_list_xinfo_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc8308 §2.1/§6 KEXINIT packet sent with ext-info-s first
<c_kexinit_xinfo> ::= <pkt_len> <padlen> <p_c_kexinit_xinfo> <padding_tx>
# rfc5656 §5 kex_algorithms offering ecmqv-sha2 first, then the ordinary methods (rfc4253 §7.1: the first client method the server also supports is used, so a server without ecmqv-sha2 falls back to the next one and the session goes on)
<kex_list_ecmqv_c> ::= <len> <kex_list_body_guess>
# rfc5656 §5 SSH_MSG_KEXINIT offering ecmqv-sha2 first (the method with implicit server authentication; a server without it uses the next method of the list)
<p_c_kexinit_ecmqv> ::= b'\x14' <cookie> <kex_list_ecmqv_c> <hk_list_c> <crypto_block> <comp_list_c> <comp_list_c> <lang_list_c> <lang_list_c> b'\x00' b'\x00\x00\x00\x00'
# rfc5656 §5/§6 KEXINIT packet offering ecmqv-sha2 only
<c_kexinit_ecmqv> ::= <pkt_len> <padlen> <p_c_kexinit_ecmqv> <padding_tx>
# rfc5656 §5 Q_C of ECMQV_INIT / packet 30: for ecmqv-sha2 a point of the curve of the host key algorithm (SEC1 §2.3.3 octet string), for the method a server fell back to a valid public value of that method (kex_gen_qc delegates to kex_gen_qc_ecmqv for ecmqv-sha2)
<qc_bytes_ecmqv> ::= <byte>+ := kex_gen_qc()
# rfc5656 §5 Q_C of ECMQV_INIT as a string
<qc_string_ecmqv> ::= <len> <qc_bytes_ecmqv>
# rfc5656 §5 SSH_MSG_ECMQV_INIT (30): string Q_C, the client's ephemeral public key octet string
<p_c_ecmqv_init> ::= b'\x1e' <qc_string_ecmqv>
# rfc5656 §5/§6 ECMQV_INIT packet
<c_ecmqv_init> ::= <pkt_len> <padlen> <p_c_ecmqv_init> <padding_tx>
# rfc5656 §5 SSH_MSG_ECMQV_REPLY (31): K_S, Q_S, HMAC tag computed on H using the shared secret
<p_s_ecmqv_reply> ::= b'\x1f' <pstring> <pstring> <pstring>
# rfc5656 §5/§6 ECMQV_REPLY packet
<s_ecmqv_reply> ::= <pkt_len> <padlen> <p_s_ecmqv_reply> <padding_rx>
# rfc5656 §5 the shared secret K of ECMQV (nearest <s_ecmqv_reply>): the observer computes it with the ECMQV primitive of SEC1 §3.4 (refs/author/sec1-v2.pdf; ecmqv_z: the client's ephemeral key pair is both of its key pairs, the server's host key and ephemeral key are the two public keys), hashes H with the SHA-2 function of the curve (rfc5656 §6.4), verifies the HMAC tag (ecmqv_reply_ok) and derives the keys of <newkeys_state> from K and H like for the other methods. No tested server implements ecmqv-sha2, so the computation is checked offline against a server written for the purpose (tools/ecmqvtest.py).
# rfc4253 §7 after a guessed packet that is right the server answers it with the key exchange reply; when the guess is wrong the server stays silent and the client disconnects
<kex_guess_right_state> ::= <unsol_plain>* (<Server:s_ecdh_reply> <newkeys_state> | <kex_misc> <kex_guess_right_state> | <Client:c_disconnect_plain> | <end_plain>)
# rfc4253 §7.1 a further KEXINIT during the key exchange: the server MUST NOT accept it as part of the exchange; the session ends
<kex_second> ::= <Client:c_kexinit_second> (<end_plain> | <Client:c_disconnect_plain>)
# rfc5656 §4/§5 the server's reply to packet 30 and the key exchange's completion: the ECMQV_REPLY after ecmqv-sha2 was negotiated (also the reply to a guessed packet of a server that supports it), or the ECDH_REPLY of the method the server fell back to (same wire form, one nonterminal; ecmqv_reply_ok tells them apart by the negotiated method)
<ecmqv_reply> ::= <Server:s_ecmqv_reply> <newkeys_state>
# rfc5656 §5 ECMQV key exchange (implicit server authentication): ECMQV_INIT then ECMQV_REPLY and NEWKEYS, or the server (which does not support ecmqv-sha2) uses the next method of the list: the client's packet 30 then is the ECDH_INIT of that method (rfc5656 §4 and §5 number both 30), its Q_C is generated for the negotiated method (kex_gen_qc: the curve of the host key for ecmqv-sha2, the method's own point otherwise, so it never breaks the validation requirement), and the reply is that method's ECDH_REPLY: it has the wire form of the ECMQV_REPLY (31), so ONE reply nonterminal <ecmqv_reply> takes both and the constraint ecmqv_reply_ok checks the tag or the signature according to the negotiated method; or the server disconnects; the client's IGNORE, DEBUG and DISCONNECT are allowed (rfc4253 §11)
<kex_state_ecmqv> ::= <unsol_plain>* (<Client:c_ecmqv_init> (<ecmqv_reply> | <end_plain> | <Client:c_disconnect_plain>) | <ecdh_init_brk> | <kex_misc> <kex_state_ecmqv> | <Client:c_disconnect_plain> | <end_plain>)
# rfc4253 §7 / rfc5656 §5 / rfc8308 §2.1 first-exchange variants of the client's KEXINIT: wrong and right guessed packet, TRUE without a guessed packet, the wrong indicator, ECMQV (grouped, so that most sessions go on with a plain KEXINIT)
<hello3_feat> ::= <Client:c_kexinit_guess_wrong> <Client:c_ecdh_init_guess> (<kex_state> | <ecmqv_reply>) | <Client:c_kexinit_guess_right> <Client:c_ecdh_init_guess> <kex_guess_right_state> | <Client:c_kexinit_true_noguess> <Client:c_ecdh_init> <kex_state> | <Client:c_kexinit_xinfo> <kex_state> | <Client:c_kexinit_ecmqv> <kex_state_ecmqv>
# rfc4253 §11.1 the server terminates the connection before keys are in use
<end_plain> ::= <Server:s_disconnect_plain> <Server:s_closed> | <Server:s_closed>
# rfc4253 §11.1 the server terminates the connection
<end_enc> ::= <Server:s_disconnect> <Server:s_closed> | <Server:s_closed>
# rfc4253 §11.1 the server terminates the connection with a DISCONNECT message
<end_disc> ::= <Server:s_disconnect> <Server:s_closed>
# rfc4253 §7.3 each side sends NEWKEYS; the order is free; the server sends EXT_INFO right after its NEWKEYS if the client offered ext-info-c (rfc8308 §2.4)
<newkeys_state> ::= <unsol_plain>* (<Server:s_newkeys> <ext_opt> <Client:c_newkeys> <ext_c_cont> | <Client:c_newkeys> <Server:s_newkeys> <ext_opt> <ext_c_cont> | <kex_misc> <newkeys_state> | <Client:c_disconnect_plain>)
# rfc8308 §2.4/§3.2.1 the client's EXT_INFO (when the server sent ext-info-s) and the state after it: a client that offers delay-compression goes on in the states of rfc8308 §3.2.1, which have no key re-exchange before USERAUTH_SUCCESS (and, with the extension negotiated, none before NEWCOMPRESS); other clients in <state_service>; a server that does not implement EXT_INFO answers UNIMPLEMENTED (rfc4253 §11.4), which every state accepts as a message of the server on its own initiative
<ext_c_cont> ::= <Client:c_ext_info>? <state_service> | <Client:c_ext_info_dc> <dc_state_service>
# rfc8308 §2.4 SSH_MSG_EXT_INFO immediately after NEWKEYS
<ext_opt> ::= <Server:s_ext_info>?
# rfc4253 §11 / rfc4252 §5.4 / rfc4254 §4 messages the server sends on its own initiative, with a valid reply to each (IGNORE/DEBUG/BANNER: none; GLOBAL_REQUEST with want reply: REQUEST_FAILURE; CHANNEL_OPEN: OPEN_FAILURE; KEXINIT: the re-exchange)
<unsol> ::= <Server:s_ignore> | <Server:s_debug> | <Server:s_unimplemented> | <Server:s_ua_banner> | <Server:s_global_request_wr> <Client:c_request_failure> | <Server:s_global_request_nr> | <Server:s_global_request_elev> | <Server:s_chan_open> <Client:c_chan_open_failure> | <srv_rekey>
# rfc4253 §11.2 SSH_MSG_IGNORE (any state after NEWKEYS)
<exch_ignore> ::= <Client:c_ignore>
# rfc4253 §11.3 SSH_MSG_DEBUG (any state after NEWKEYS)
<exch_debug> ::= <Client:c_debug>
# rfc8308 §2.4 SSH_MSG_EXT_INFO sent later than directly after the first NEWKEYS (any state after NEWKEYS; UNIMPLEMENTED of the server is accepted by <unsol>)
<exch_ext_info_late> ::= <Client:c_ext_info_late> | <Client:c_ext_info_bad_dc>
# rfc4253 §11.4 SSH_MSG_UNIMPLEMENTED (any state after NEWKEYS)
<exch_unimplemented> ::= <Client:c_unimplemented>
# rfc4253 §11.1 SSH_MSG_DISCONNECT from the client ends the connection
<exch_disconnect> ::= <Client:c_disconnect>
# rfc4250 §4.2.1 DISCONNECT with reason code 0 ends the connection
<exch_disconnect_zero> ::= <Client:c_disconnect_zero>
# rfc4253 §11.1 a message after the client's own DISCONNECT (the sender MUST NOT send data after it)
<exch_disconnect_then_data> ::= <Client:c_disconnect> <Client:c_ignore> <end_enc>
# rfc8308 §3.2 the use of delay-compression after USERAUTH_SUCCESS: the client sends the trigger message NEWCOMPRESS and its next message (an IGNORE) is compressed with the renegotiated algorithm when both parties sent the extension (the observer then switches the stream: no reply is defined, the server's own switch followed USERAUTH_SUCCESS); a server that did not negotiate the extension answers the NEWCOMPRESS with UNIMPLEMENTED (accepted in the state that follows, <unsol>) and the IGNORE stays uncompressed
<newcompress_use> ::= <Client:c_newcompress> <Client:c_ignore>
# rfc8308 §3.2.2 SSH_MSG_NEWCOMPRESS without a negotiated delay-compression: UNIMPLEMENTED (message 8 is not defined for the transport without the extension); the state goes on afterwards (shared by every state after NEWKEYS)
<newcompress_ok> ::= <Client:c_newcompress> <Server:s_ignore>? <Server:s_unimplemented>
# rfc8308 §3.2.2 SSH_MSG_NEWCOMPRESS answered by a disconnect of the server (shared by every state after NEWKEYS)
<newcompress_abort> ::= <Client:c_newcompress> <Server:s_ignore>? (<end_enc> | <Client:c_disconnect>)
# rfc8308 §3.2.1 the state after the client's EXT_INFO with delay-compression, before the service request: the client MUST NOT initiate a key re-exchange until USERAUTH_SUCCESS was received (and, with the extension negotiated, its NEWCOMPRESS was sent), so there is no re-exchange here (the breaker is <dc_rekey_brk_service>)
<dc_state_service> ::= <unsol>* (<exch_service_userauth_dc> | <exch_ignore> <dc_state_service> | <exch_debug> <dc_state_service> | <exch_unimplemented> <dc_state_service> | <dc_rekey_brk_service> | <exch_disconnect> | <end_enc>)
# rfc4253 §10 service request for ssh-userauth in the states of rfc8308 §3.2.1
<exch_service_userauth_dc> ::= <Client:c_service_request_userauth> <Server:s_ignore>* (<Server:s_service_accept> <dc_state_auth> | <end_enc>)
# rfc8308 §3.2/§3.2.1 after USERAUTH_SUCCESS the client sends the trigger message NEWCOMPRESS before anything else: with the extension negotiated the compression changes (<newcompress_use>), without it the server answers UNIMPLEMENTED or disconnects (<newcompress_ok>, <newcompress_abort>); either way the key re-exchange is allowed afterwards (<state_conn>); either party may end the connection at any time (rfc4253 §11.1: the client's DISCONNECT <exch_disconnect>, the server's disconnect or close <end_enc>)
<dc_conn> ::= <unsol>* (<newcompress_use> <state_conn> | <newcompress_ok> <state_conn> | <newcompress_abort> | <exch_disconnect> | <end_enc>)
# rfc8308 §3.2.1 breaker: a client that offered delay-compression initiates a key re-exchange before USERAUTH_SUCCESS (MUST NOT); the other party MAY disconnect, so every reply is accepted: the re-exchange completes or the connection ends
<dc_rekey_brk_service> ::= <rekey_ok> <dc_state_service> | <rekey_abort>
# rfc8308 §3.2.1 breaker: as <dc_rekey_brk_service>, in the authentication state
<dc_rekey_brk_auth> ::= <rekey_ok> <dc_state_auth> | <rekey_abort>
# rfc4253 §9 key re-exchange (ECDH, finite-field DH, guessed packet variants) that ends in the NEWKEYS of both sides; shared by every state after NEWKEYS, which goes on in its own state
<rekey_ok> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init> <Server:s_rekey_dh_reply> <rekey_newkeys> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <Server:s_rekey_gex_reply> <rekey_newkeys> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys> | <Client:c_rekey_kexinit_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_guess> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <rekey_newkeys>
# rfc4253 §9 key re-exchange that the server ends (disconnect, close) or the client abandons with DISCONNECT; shared by every state after NEWKEYS
<rekey_abort> ::= <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init> <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_dh> <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_gex> <end_enc> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <end_enc> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <rekey_srv_kexinit> <end_enc> | <Client:c_rekey_kexinit_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_guess> <end_enc> | <Client:c_rekey_kexinit_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_guess> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <end_enc> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> | <Client:c_rekey_kexinit_guess> <Client:c_rekey_ecdh_init_guess> <Client:c_disconnect> | <Client:c_rekey_kexinit_guess> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init_guess> <Client:c_disconnect> | <Client:c_rekey_kexinit> <Client:c_disconnect> <rekey_late_ecdh>* <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_disconnect> <rekey_late_ecdh>* <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Client:c_disconnect> <rekey_late_ecdh>* <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <Server:s_rekey_newkeys> <Client:c_disconnect> <rekey_late_ecdh>* <end_enc> | <Client:c_rekey_kexinit> <rekey_srv_kexinit> <Client:c_rekey_ecdh_init> <Server:s_rekey_ecdh_reply> <Client:c_rekey_newkeys> <Client:c_disconnect> <rekey_late_ecdh>* <end_enc> | <Client:c_rekey_kexinit_dh> <Client:c_disconnect> <rekey_late_dh>* <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_disconnect> <rekey_late_dh>* <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init> <Client:c_disconnect> <rekey_late_dh>* <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init> <Server:s_rekey_dh_reply> <Server:s_rekey_newkeys> <Client:c_disconnect> <rekey_late_dh>* <end_enc> | <Client:c_rekey_kexinit_dh> <rekey_srv_kexinit> <Client:c_rekey_dh_init> <Server:s_rekey_dh_reply> <Client:c_rekey_newkeys> <Client:c_disconnect> <rekey_late_dh>* <end_enc> | <Client:c_rekey_kexinit_gex> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <Server:s_rekey_gex_reply> <Server:s_rekey_newkeys> <Client:c_disconnect> <rekey_late_gex>* <end_enc> | <Client:c_rekey_kexinit_gex> <rekey_srv_kexinit> <Client:c_rekey_gex_request> <Server:s_rekey_gex_group> <Client:c_rekey_gex_init> <Server:s_rekey_gex_reply> <Client:c_rekey_newkeys> <Client:c_disconnect> <rekey_late_gex>* <end_enc>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_service>: UNIMPLEMENTED
<exch_unknown_type_reserved_service> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_service> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_service>: UNIMPLEMENTED
<exch_unknown_type_local_service> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_service> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_service>: UNIMPLEMENTED
<exch_unknown_type_gap_service> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_service> | <end_enc>)
# rfc4253 §10 transport established, awaiting service request
<state_service> ::= <unsol>* (<exch_service_userauth> | <exch_service_connection> | <exch_service_unknown> | <exch_unknown_type_reserved_service> | <exch_unknown_type_local_service> | <exch_unknown_type_gap_service> | <exch_ignore> <state_service> | <exch_debug> <state_service> | <exch_unimplemented> <state_service> | <exch_ext_info_late> <state_service> | <newcompress_ok> <state_service> | <newcompress_abort> | <rekey_ok> <state_service> | <rekey_abort> | <exch_disconnect> | <end_enc>)
# rfc4253 §10 request ssh-userauth: SERVICE_ACCEPT, or the server disconnects
<exch_service_userauth> ::= <Client:c_service_request_userauth> <Server:s_ignore>* (<Server:s_service_accept> <state_auth> | <end_enc>)
# TODO: rfc4253 §7 after a key exchange with implicit server authentication (ecmqv-sha2, rfc5656 §5; the GSS-API methods are a todo of their own) the client MUST wait for the reply to its service request before it sends any further data (nearest <exch_service_userauth>, <ecmqv_reply>): the request that breaks it would be a second client message (e.g. a USERAUTH_REQUEST) planned right behind SERVICE_REQUEST. Fandango sends a planned client message only after it has waited the planned-message timeout of the driver for a message of the server, so the second message goes out after the SERVICE_ACCEPT (which every tested server sends within milliseconds) has arrived: the derived order is the answer between the two requests, and a grammar that plans two requests in a row meets the first answer where it expects the second request. The pipelined order needs the time between two messages, which the test setup cannot provide (Fandango's timers are the session's only clock): rule 6, the same reason as the pipelined authentication requests of rfc4252 §5.1 (TODO at <exch_ua_after_success>). The requirement holds only after the key exchange has shown the property (the method is known to the observer from the KEXINIT exchange); no reaction is mandatory for the breaker, so every reply would be accepted.
# rfc4253 §10 request ssh-connection before authentication
<exch_service_connection> ::= <Client:c_service_request_connection> <Server:s_ignore>* (<Server:s_service_accept> <state_service> | <end_enc>)
# rfc4253 §10 unknown service: the server MUST disconnect
<exch_service_unknown> ::= <Client:c_service_request_unknown> <end_enc>
# rfc4253 §11.4 unrecognized message type 192-255: UNIMPLEMENTED
<exch_unknown_type_local> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range: UNIMPLEMENTED
<exch_unknown_type_gap> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 128-191: UNIMPLEMENTED
<exch_unknown_type_reserved> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_auth> | <end_enc>)
# ======== publickey queries with keys of other algorithms the server does not know (second kind of request: wrong values), rfc4252 §7, rfc8709 §3, rfc5656 §3, rfc8332 §3, rfc4253 §6.6 ========
# rfc8709 §3 public key algorithm name ssh-ed448
<pk_algo_ed448> ::= b'\x00\x00\x00\x09\x73\x73\x68\x2d\x65\x64\x34\x34\x38'
# rfc8709 §3 public key blob of a key the server does not know
<pk_blob_ed448> ::= b'\x00\x00\x00\x4a\x00\x00\x00\x09\x73\x73\x68\x2d\x65\x64\x34\x34\x38\x00\x00\x00\x39' <byte>{57}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-ed448 key (rfc8709 §3)
<c_ua_pubkey_query_ed448> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_ed448>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-ed448 key (rfc8709 §3)
<p_c_ua_pubkey_query_ed448> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_ed448> <pk_blob_ed448> := unseal_packet(<c_ua_pubkey_query_ed448>)
# rfc4252 §7 publickey query with an unknown ssh-ed448 key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_ed448> ::= <Client:c_ua_pubkey_query_ed448> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc5656 §3.1 public key algorithm name ecdsa-sha2-nistp256
<pk_algo_ecdsa256> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x32\x35\x36'
# rfc5656 §3.1 public key blob of a key the server does not know
<pk_blob_ecdsa256> ::= b'\x00\x00\x00\x68\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x32\x35\x36\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x32\x35\x36\x00\x00\x00\x41\x04' <byte>{64}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp256 key (rfc5656 §3.1)
<c_ua_pubkey_query_ecdsa256> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_ecdsa256>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp256 key (rfc5656 §3.1)
<p_c_ua_pubkey_query_ecdsa256> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_ecdsa256> <pk_blob_ecdsa256> := unseal_packet(<c_ua_pubkey_query_ecdsa256>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp256 key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_ecdsa256> ::= <Client:c_ua_pubkey_query_ecdsa256> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc5656 §3.1 public key algorithm name ecdsa-sha2-nistp384
<pk_algo_ecdsa384> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x33\x38\x34'
# rfc5656 §3.1 public key blob of a key the server does not know
<pk_blob_ecdsa384> ::= b'\x00\x00\x00\x88\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x33\x38\x34\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x33\x38\x34\x00\x00\x00\x61\x04' <byte>{96}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp384 key (rfc5656 §3.1)
<c_ua_pubkey_query_ecdsa384> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_ecdsa384>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp384 key (rfc5656 §3.1)
<p_c_ua_pubkey_query_ecdsa384> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_ecdsa384> <pk_blob_ecdsa384> := unseal_packet(<c_ua_pubkey_query_ecdsa384>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp384 key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_ecdsa384> ::= <Client:c_ua_pubkey_query_ecdsa384> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc5656 §3.1 public key algorithm name ecdsa-sha2-nistp521
<pk_algo_ecdsa521> ::= b'\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x35\x32\x31'
# rfc5656 §3.1 public key blob of a key the server does not know
<pk_blob_ecdsa521> ::= b'\x00\x00\x00\xac\x00\x00\x00\x13\x65\x63\x64\x73\x61\x2d\x73\x68\x61\x32\x2d\x6e\x69\x73\x74\x70\x35\x32\x31\x00\x00\x00\x08\x6e\x69\x73\x74\x70\x35\x32\x31\x00\x00\x00\x85\x04' <byte>{132}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp521 key (rfc5656 §3.1)
<c_ua_pubkey_query_ecdsa521> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_ecdsa521>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ecdsa-sha2-nistp521 key (rfc5656 §3.1)
<p_c_ua_pubkey_query_ecdsa521> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_ecdsa521> <pk_blob_ecdsa521> := unseal_packet(<c_ua_pubkey_query_ecdsa521>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp521 key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_ecdsa521> ::= <Client:c_ua_pubkey_query_ecdsa521> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc4253 §6.6 public key algorithm name ssh-rsa
<pk_algo_rsa> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61'
# rfc4253 §6.6 public key blob of a key the server does not know
<pk_blob_rsa> ::= b'\x00\x00\x01\x17\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61\x00\x00\x00\x03\x01\x00\x01\x00\x00\x01\x01\x00' <byte>{256}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-rsa key (rfc4253 §6.6)
<c_ua_pubkey_query_rsa> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_rsa>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-rsa key (rfc4253 §6.6)
<p_c_ua_pubkey_query_rsa> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_rsa> <pk_blob_rsa> := unseal_packet(<c_ua_pubkey_query_rsa>)
# rfc4252 §7 publickey query with an unknown ssh-rsa key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_rsa> ::= <Client:c_ua_pubkey_query_rsa> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc4253 §6.6 public key algorithm name ssh-dss
<pk_algo_dss> ::= b'\x00\x00\x00\x07\x73\x73\x68\x2d\x64\x73\x73'
# rfc4253 §6.6 public key blob of a key the server does not know
<pk_blob_dss> ::= b'\x00\x00\x00\x90\x00\x00\x00\x07\x73\x73\x68\x2d\x64\x73\x73\x00\x00\x00\x81\x00' <byte>{128}
# rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-dss key (rfc4253 §6.6)
<c_ua_pubkey_query_dss> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_dss>)
# payload of rfc4252 §7 USERAUTH_REQUEST publickey query with an unknown ssh-dss key (rfc4253 §6.6)
<p_c_ua_pubkey_query_dss> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_dss> <pk_blob_dss> := unseal_packet(<c_ua_pubkey_query_dss>)
# rfc4252 §7 publickey query with an unknown ssh-dss key: FAILURE (or PK_OK from a server that accepts every key)
<exch_ua_pubkey_query_dss> ::= <Client:c_ua_pubkey_query_dss> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc8332 §3.2 public key algorithm name rsa-sha2-256
<pk_algo_rsa256> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36'
# rfc8332 §3.2 ssh-rsa key blob of a key the server does not know
<pk_blob_rsa256> ::= b'\x00\x00\x01\x17\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61\x00\x00\x00\x03\x01\x00\x01\x00\x00\x01\x01\x00' <byte>{256}
# rfc8332 §3.2 USERAUTH_REQUEST publickey query with algorithm rsa-sha2-256 and an unknown RSA key
<c_ua_pubkey_query_rsa256> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_rsa256>)
# payload of rfc8332 §3.2 USERAUTH_REQUEST publickey query with algorithm rsa-sha2-256 and an unknown RSA key
<p_c_ua_pubkey_query_rsa256> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_rsa256> <pk_blob_rsa256> := unseal_packet(<c_ua_pubkey_query_rsa256>)
# rfc8332 §3.2 publickey query with rsa-sha2-256 and an unknown key
<exch_ua_pubkey_query_rsa256> ::= <Client:c_ua_pubkey_query_rsa256> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc8332 §3.2 public key algorithm name rsa-sha2-512
<pk_algo_rsa512> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32'
# rfc8332 §3.2 ssh-rsa key blob of a key the server does not know
<pk_blob_rsa512> ::= b'\x00\x00\x01\x17\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61\x00\x00\x00\x03\x01\x00\x01\x00\x00\x01\x01\x00' <byte>{256}
# rfc8332 §3.2 USERAUTH_REQUEST publickey query with algorithm rsa-sha2-512 and an unknown RSA key
<c_ua_pubkey_query_rsa512> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_rsa512>)
# payload of rfc8332 §3.2 USERAUTH_REQUEST publickey query with algorithm rsa-sha2-512 and an unknown RSA key
<p_c_ua_pubkey_query_rsa512> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_rsa512> <pk_blob_rsa512> := unseal_packet(<c_ua_pubkey_query_rsa512>)
# rfc8332 §3.2 publickey query with rsa-sha2-512 and an unknown key
<exch_ua_pubkey_query_rsa512> ::= <Client:c_ua_pubkey_query_rsa512> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc8332 §3.2 public key algorithm rsa-sha2-256
<pk_algo_rs256> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36'
# rfc8332 §3.2 public key algorithm rsa-sha2-512
<pk_algo_rs512> ::= b'\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32'
# rfc4253 §6.6 ssh-rsa public key blob (string 'ssh-rsa', mpint e, mpint n) of the RSA test key (an authorized key of the servers)
<pk_blob_rsa_ok> ::= b'\x00\x00\x01\x17\x00\x00\x00\x07\x73\x73\x68\x2d\x72\x73\x61\x00\x00\x00\x03\x01\x00\x01\x00\x00\x01\x01\x00\xc8\xd4\x39\x34\x21\x68\x92\xfd\x93\xb3\x1b\x04\xcd\xb4\xcd\x64\x10\x47\x0b\x64\x09\x44\x69\xc4\x23\x73\x62\xa2\xb2\x02\x08\x6e\x1e\xd4\xf4\x9d\xc1\xb2\xc5\xf4\x5c\x31\x57\x1b\x20\xa6\xee\x33\xf3\x18\xb1\xc4\x19\x4f\xa1\xce\xfa\x5a\xd5\xa9\xd4\x84\xd9\x5e\xca\xba\x79\x91\xb8\x5a\x36\x8b\x0c\x31\xcf\xbd\x9c\x6e\x82\xc4\xc7\xda\xd1\xbe\x69\x69\x68\x9d\x21\xb4\xa7\xe6\x80\x2b\x36\xab\x53\xc1\xb2\x72\xbf\x7e\xbc\x53\x9e\x2b\x0b\xcb\xa9\x1a\xb6\xc2\x30\x95\xca\x61\xd4\xfa\xf1\x8a\xec\x39\x13\xa2\xa4\x2d\x1e\x16\x7f\x87\x4b\xa6\x09\xd6\xdf\xad\xcd\xbe\x6d\x81\x19\xd7\x1a\x52\x3c\xfb\x88\x2b\x8a\xe8\x40\x6a\xe7\x8e\x95\x33\xa8\x4f\x7d\xd1\xcb\xa6\xbb\xa1\x65\x12\xfb\xbe\xc6\x90\x5e\x26\x76\x55\x81\x82\x41\xaa\x16\x82\xd3\x8f\xa9\x59\x97\x22\xc6\x91\x45\x95\x4f\x98\x16\xf4\x47\xdf\x2f\x8a\xe9\x91\x0d\xc7\x4e\xdd\xb2\x24\xd4\xdd\x3a\x09\x7a\xad\x16\x4d\xab\x21\x2f\xb8\xbd\xc2\xdf\xf1\x8c\x66\x5f\x3f\xa2\xd5\x6a\x4e\xb1\x79\xe5\x6c\xdc\xe0\x5d\x8a\x02\xe4\x4c\x00\x5e\xd0\x3a\xde\xff\x2e\xec\xc8\x67\x27\x7d\x6c\xd5\x65'
# rfc8332 §3.2 RSASSA-PKCS1-v1_5 signature with SHA-256 over session id and request fields (256 bytes of the 2048-bit test key)
<rsa_sig_256_value> ::= rb'[\x00-\xff]{256}' := rsa_sig_value('rsa-sha2-256', 'rsa-sha2-256')
# rfc8332 §3.2 RSASSA-PKCS1-v1_5 signature with SHA-512 over session id and request fields
<rsa_sig_512_value> ::= rb'[\x00-\xff]{256}' := rsa_sig_value('rsa-sha2-512', 'rsa-sha2-512')
# rfc8332 §3.2 RSASSA-PKCS1-v1_5 signature with SHA-512 over a request that names rsa-sha2-256
<rsa_sig_mismatch_value> ::= rb'[\x00-\xff]{256}' := rsa_sig_value('rsa-sha2-256', 'rsa-sha2-512')
# rfc8332 §3.2 signature blob: string 'rsa-sha2-256', string signature (the name equals the request's public key algorithm name, C121)
<pk_sig_rs256> ::= b'\x00\x00\x01\x14\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x32\x35\x36\x00\x00\x01\x00' <rsa_sig_256_value>
# rfc8332 §3.2 signature blob: string 'rsa-sha2-512', string signature (the name equals the request's public key algorithm name, C121)
<pk_sig_rs512> ::= b'\x00\x00\x01\x14\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32\x00\x00\x01\x00' <rsa_sig_512_value>
# rfc8332 §3.2 signature blob whose algorithm name (rsa-sha2-512) differs from the 'public key algorithm name' of the request (rsa-sha2-256) (C121)
<pk_sig_rs_mismatch> ::= b'\x00\x00\x01\x14\x00\x00\x00\x0c\x72\x73\x61\x2d\x73\x68\x61\x32\x2d\x35\x31\x32\x00\x00\x01\x00' <rsa_sig_mismatch_value>
# rfc8332 §3.2 publickey query with the RSA test key and rsa-sha2-256
<c_ua_pubkey_query_rsa_ok256> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_query_rsa_ok256>)
# payload of rfc8332 §3.2 publickey query with the RSA test key and rsa-sha2-256
<p_c_ua_pubkey_query_rsa_ok256> ::= <ua_head_valid> <meth_publickey> <bool_false> <pk_algo_rs256> <pk_blob_rsa_ok> := unseal_packet(<c_ua_pubkey_query_rsa_ok256>)
# rfc8332 §3.2 signed publickey request with rsa-sha2-256 and the RSA test key
<c_ua_pubkey_signed_rs256> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_signed_rs256>)
# payload of rfc8332 §3.2 signed publickey request with rsa-sha2-256 and the RSA test key
<p_c_ua_pubkey_signed_rs256> ::= <ua_head_valid> <meth_publickey> <bool_true> <pk_algo_rs256> <pk_blob_rsa_ok> <pk_sig_rs256> := unseal_packet(<c_ua_pubkey_signed_rs256>)
# rfc8332 §3.2 signed publickey request with rsa-sha2-512 and the RSA test key
<c_ua_pubkey_signed_rs512> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_signed_rs512>)
# payload of rfc8332 §3.2 signed publickey request with rsa-sha2-512 and the RSA test key
<p_c_ua_pubkey_signed_rs512> ::= <ua_head_valid> <meth_publickey> <bool_true> <pk_algo_rs512> <pk_blob_rsa_ok> <pk_sig_rs512> := unseal_packet(<c_ua_pubkey_signed_rs512>)
# rfc8332 §3.2 signed publickey request whose signature names another algorithm (rsa-sha2-512) than the request (rsa-sha2-256) (C121)
<c_ua_pubkey_rs_mismatch> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_pubkey_rs_mismatch>)
# payload of rfc8332 §3.2 signed publickey request whose signature names another algorithm (rsa-sha2-512) than the request (rsa-sha2-256) (C121)
<p_c_ua_pubkey_rs_mismatch> ::= <ua_head_valid> <meth_publickey> <bool_true> <pk_algo_rs256> <pk_blob_rsa_ok> <pk_sig_rs_mismatch> := unseal_packet(<c_ua_pubkey_rs_mismatch>)
# rfc8332 §3.2 publickey query with the RSA key: PK_OK or FAILURE (the key may not be an authorized key of a server)
<exch_ua_pubkey_query_rsa_ok256> ::= <Client:c_ua_pubkey_query_rsa_ok256> <Server:s_ignore>* (<Server:s_ua_pk_ok> <state_auth> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc8332 §3.2 signed rsa-sha2-256 request
<exch_ua_pubkey_signed_rs256> ::= <Client:c_ua_pubkey_signed_rs256> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <end_enc>)
# rfc8332 §3.2 signed rsa-sha2-512 request
<exch_ua_pubkey_signed_rs512> ::= <Client:c_ua_pubkey_signed_rs512> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <end_enc>)
# rfc8332 §3.2 the signature's algorithm name differs from the request's: the server MAY apply arbitrary penalties (failure, disconnect); AsyncSSH verifies the signature with the algorithm of the blob and accepts (C121)
<exch_ua_pubkey_rs_mismatch> ::= <Client:c_ua_pubkey_rs_mismatch> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §4 user authentication in progress; server messages of its own accepted between exchanges
<state_auth> ::= <unsol>* (<auth_core> | <exch_ua_pubkey_signed> | <exch_ignore> <state_auth> | <exch_debug> <state_auth> | <exch_unimplemented> <state_auth> | <exch_ext_info_late> <state_auth> | <newcompress_ok> <state_auth> | <newcompress_abort> | <rekey_ok> <state_auth> | <rekey_abort> | <exch_disconnect> | <exch_unknown_type_local> | <exch_unknown_type_reserved> | <exch_unknown_type_gap> | <end_enc>)
# rfc4252 §5 authentication requests (all but the signed publickey request, which depends on the state)
<auth_core> ::= <exch_ua_none> | <exch_ua_none_bad_user> | <exch_ua_bad_service> | <exch_ua_unknown_method> | <exch_ua_password> | <exch_ua_password_bad_pw> | <exch_ua_password_expired> | <exch_ua_password_bad_user> | <exch_ua_password_change> | <exch_ua_password_change_bad_old> | <exch_ua_kbdint> | <exch_ua_kbdint_submethods> | <exch_ua_kbdint_bad_user> | <exch_ua_pubkey_query> | <exch_ua_pubkey_query_bad_key> | <exch_ua_pubkey_unsupported> | <exch_ua_pubkey_bad_sig> | <exch_ua_hostbased> | <exch_ua_hostbased_bad_host> | <exch_ua_hostbased_bad_cuser> | <exch_ua_hostbased_bad_sig> | <exch_ua_hostbased_valid> | <exch_ua_pubkey_query_ed448> | <exch_ua_pubkey_query_ecdsa256> | <exch_ua_pubkey_query_ecdsa384> | <exch_ua_pubkey_query_ecdsa521> | <exch_ua_pubkey_query_rsa> | <exch_ua_pubkey_query_dss> | <exch_ua_pubkey_query_rsa256> | <exch_ua_pubkey_query_rsa512> | <exch_ua_pubkey_query_rsa_ok256> | <exch_ua_pubkey_signed_rs256> | <exch_ua_pubkey_signed_rs512> | <exch_ua_pubkey_rs_mismatch> | <exch_ua_gssapi> | <exch_ua_gssapi_unsupported> | <exch_ua_gssapi_multi> | <exch_ua_gssapi_empty> | <exch_ua_gssapi_bad_user> | <exch_ua_nonutf8_user> | <exch_ua_gssapi_nonutf8_user> | <exch_ua_password_nonutf8> | <exch_ua_malformed> | <exch_ua_gssapi_keyex>
# rfc4252 §5.2 none request: FAILURE (partial success FALSE: nothing was processed, C60), or SUCCESS if no authentication is needed (C63)
<exch_ua_none> ::= <Client:c_ua_none> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <end_enc>)
# rfc4252 §5 non-existent service: never accepted (C56): FAILURE or disconnect
<exch_ua_bad_service> ::= <Client:c_ua_bad_service> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §5 non-existent user: never accepted (C57), FAILURE with partial success FALSE (C60), or disconnect
<exch_ua_none_bad_user> ::= <Client:c_ua_none_bad_user> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §5 unknown method: FAILURE (partial success FALSE)
<exch_ua_unknown_method> ::= <Client:c_ua_unknown_method> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §5 USERAUTH_REQUEST header for the account whose password has expired (AsyncSSH: PasswordChangeRequired; the other servers do not have it)
<ua_head_expired> ::= b'\x32' b'\x00\x00\x00\x07\x65\x78\x70\x69\x72\x65\x64' <string_lit_connection>
# rfc4252 §8 USERAUTH_REQUEST password for the account with an expired password (C69): the password is right, the server MUST NOT accept it
<c_ua_password_expired> ::= <elen> <ct> <tag> := seal_packet(<p_c_ua_password_expired>)
# payload of rfc4252 §8 USERAUTH_REQUEST password for the account with an expired password (C69): the password is right, the server MUST NOT accept it
<p_c_ua_password_expired> ::= <ua_head_expired> <meth_password> <bool_false> <password_valid> := unseal_packet(<c_ua_password_expired>)
# rfc4252 §8 password of an account whose password has expired (AsyncSSH: PasswordChangeRequired): the messages of the session do not show that the password is expired, so every reply the spec allows to a password request is accepted: SUCCESS, FAILURE, PASSWD_CHANGEREQ (C69)
<exch_ua_password_expired> ::= <Client:c_ua_password_expired> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <Server:s_ua_passwd_changereq> <state_auth> | <end_enc>)
# rfc4252 §8 password request with the valid password: SUCCESS, FAILURE (partial success TRUE or FALSE), or PASSWD_CHANGEREQ
<exch_ua_password> ::= <Client:c_ua_password> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <Server:s_ua_passwd_changereq> <state_auth> | <end_enc>)
# rfc4252 §8 wrong password: FAILURE with partial success FALSE (C60), or disconnect
<exch_ua_password_bad_pw> ::= <Client:c_ua_password_bad_pw> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §8 password for a non-existent user: never accepted (C57)
<exch_ua_password_bad_user> ::= <Client:c_ua_password_bad_user> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §8 password change request with the valid old password
<exch_ua_password_change> ::= <Client:c_ua_password_change> <Server:s_ignore>* (<Server:s_ua_failure> <state_auth> | <Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_passwd_changereq> <state_auth> | <end_enc>)
# rfc4252 §8 password change request with a wrong old password: FAILURE or PASSWD_CHANGEREQ
<exch_ua_password_change_bad_old> ::= <Client:c_ua_password_change_bad_old> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_passwd_changereq> <state_auth> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive: INFO_REQUEST, FAILURE or SUCCESS (C72)
<exch_ua_kbdint> ::= <Client:c_ua_kbdint> <Server:s_ignore>* (<Server:s_ua_info_request> <state_kbd> | <Server:s_ua_failure_np> <state_auth> | <Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive with submethods hint
<exch_ua_kbdint_submethods> ::= <Client:c_ua_kbdint_submethods> <Server:s_ignore>* (<Server:s_ua_info_request> <state_kbd> | <Server:s_ua_failure_np> <state_auth> | <Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive for a non-existent user (never SUCCESS, C57)
<exch_ua_kbdint_bad_user> ::= <Client:c_ua_kbdint_bad_user> <Server:s_ignore>* (<Server:s_ua_info_request> <state_kbd_bu> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §7 publickey query: PK_OK or FAILURE (C66); PK_OK shows the key acceptable: the observer remembers it and the where of USERAUTH_FAILURE (schema F) then requires partial success TRUE for the signed request of the same key (C59/C64/C67)
<exch_ua_pubkey_query> ::= <Client:c_ua_pubkey_query> <Server:s_ignore>* (<Server:s_ua_pk_ok> <state_auth> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §7 query with a key the user does not have: FAILURE, or PK_OK if the server is configured to accept the key (Apache MINA SSHD accepts every key); PK_OK for this key shows nothing about the key, so the state is the plain authentication state
<exch_ua_pubkey_query_bad_key> ::= <Client:c_ua_pubkey_query_bad_key> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_pk_ok> <state_auth> | <end_enc>)
# rfc4252 §7 unsupported public key algorithm: rejected (C65)
<exch_ua_pubkey_unsupported> ::= <Client:c_ua_pubkey_unsupported_algo> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §7 signed publickey request with the configured key: SUCCESS, or FAILURE (after PK_OK for the same key the where of USERAUTH_FAILURE accepts only partial success TRUE: both checks of RFC 4252 §7 succeed, C64/C67)
<exch_ua_pubkey_signed> ::= <Client:c_ua_pubkey_signed> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <end_enc>)
# rfc4252 §7 publickey request with an invalid signature: FAILURE
<exch_ua_pubkey_bad_sig> ::= <Client:c_ua_pubkey_bad_sig> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §9 hostbased request with an unknown host key: FAILURE
<exch_ua_hostbased> ::= <Client:c_ua_hostbased> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §9 hostbased request with a wrong client host name only: FAILURE
<exch_ua_hostbased_bad_host> ::= <Client:c_ua_hostbased_bad_host> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §9 hostbased request with a wrong client user name only: FAILURE
<exch_ua_hostbased_bad_cuser> ::= <Client:c_ua_hostbased_bad_cuser> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §9 hostbased request with an invalid signature only: FAILURE
<exch_ua_hostbased_bad_sig> ::= <Client:c_ua_hostbased_bad_sig> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4252 §9 hostbased request with the configured host key and a valid signature
<exch_ua_hostbased_valid> ::= <Client:c_ua_hostbased_valid> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic: FAILURE if no OID is supported (C98)
<exch_ua_gssapi> ::= <Client:c_ua_gssapi> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_gssapi_response> <state_auth> | <end_enc>)
# rfc4462 §3.3 SSH_MSG_USERAUTH_GSSAPI_RESPONSE (60)
<s_ua_gssapi_response> ::= <elen> <ct> <tag> := seal_packet_rx(<p_s_ua_gssapi_response>)
# payload of rfc4462 §3.3 SSH_MSG_USERAUTH_GSSAPI_RESPONSE (60)
<p_s_ua_gssapi_response> ::= b'\x3c' <rest> := unseal_packet(<s_ua_gssapi_response>)
# TODO: rfc4251 §5 the variable-length fields of <p_s_ua_gssapi_response> are not grammar rules (nearest <p_s_ua_gssapi_response>): the form `<rlen> <byte>{from_u32(<rlen>)}` raises a StepException in Fandango 1.3.2 and one alternative per length makes the median delay 800-1170 ms; they are checked by fields_ok (where). Forms and delays: see TODO (SERVER_OPAQUE) above.
# rfc4252 §5 user name that is not UTF-8: the user does not exist, never accepted
<exch_ua_nonutf8_user> ::= <Client:c_ua_nonutf8_user> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4462 §3.2 only unsupported OIDs: the server MUST send USERAUTH_FAILURE (no other reply, C98)
<exch_ua_gssapi_unsupported> ::= <Client:c_ua_gssapi_unsupported> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth>)
# rfc4462 §3.2 two OIDs: FAILURE if none is supported, else GSSAPI_RESPONSE for the first supported one
<exch_ua_gssapi_multi> ::= <Client:c_ua_gssapi_multi> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_gssapi_response> <state_auth> | <end_enc>)
# rfc4462 §3.2 no OID: no mechanism can be chosen, USERAUTH_FAILURE
<exch_ua_gssapi_empty> ::= <Client:c_ua_gssapi_empty> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic for a non-existent user: never accepted (FAILURE)
<exch_ua_gssapi_bad_user> ::= <Client:c_ua_gssapi_bad_user> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic with a user name that is not UTF-8: no reaction is mandatory (a server may convert the name), every reply to a gssapi-with-mic request is accepted (C99)
<exch_ua_gssapi_nonutf8_user> ::= <Client:c_ua_gssapi_nonutf8_user> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_gssapi_response> <state_auth> | <end_enc>)
# rfc4252 §8 password that is not UTF-8: the spec makes no reaction mandatory, so every reply to a password request is accepted (SUCCESS, FAILURE, PASSWD_CHANGEREQ, C68)
<exch_ua_password_nonutf8> ::= <Client:c_ua_password_nonutf8> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <Server:s_ua_passwd_changereq> <state_auth> | <end_enc>)
# rfc4252 §5 USERAUTH_REQUEST without a method name: FAILURE or disconnect
<exch_ua_malformed> ::= <Client:c_ua_malformed> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4462 §4 gssapi-keyex after a key exchange that was not GSS-API based: the server MUST return USERAUTH_FAILURE (no other reply is accepted, C102)
<exch_ua_gssapi_keyex> ::= <Client:c_ua_gssapi_keyex> <Server:s_ignore>* <Server:s_ua_failure_np> <state_auth>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_kbd>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_reserved_kbd> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_kbd>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_local_kbd> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_kbd>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_gap_kbd> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4256 §3.2 one information request outstanding (F16); a new request aborts it (rfc4252 §5)
<state_kbd> ::= <unsol>* (<exch_info_response> | <exch_info_response_bad> | <exch_info_response_count> | <auth_core> | <exch_ua_pubkey_signed> | <exch_unknown_type_reserved_kbd> | <exch_unknown_type_local_kbd> | <exch_unknown_type_gap_kbd> | <exch_ignore> <state_kbd> | <exch_debug> <state_kbd> | <exch_unimplemented> <state_kbd> | <exch_ext_info_late> <state_kbd> | <newcompress_ok> <state_kbd> | <newcompress_abort> | <rekey_ok> <state_kbd> | <rekey_abort> | <exch_disconnect> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_kbd_bu>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_reserved_kbd_bu> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd_bu> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_kbd_bu>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_local_kbd_bu> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd_bu> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_kbd_bu>: UNIMPLEMENTED; MINA answers USERAUTH_FAILURE (it takes the message as the response to its INFO_REQUEST)
<exch_unknown_type_gap_kbd_bu> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_kbd_bu> | <Server:s_ua_failure_np> <state_auth> | <end_enc>)
# rfc4256 §3.2 information request outstanding for a non-existent user: authentication is never accepted (C57)
<state_kbd_bu> ::= <unsol>* (<exch_info_response_bu> | <exch_info_response_bad_bu> | <auth_core> | <exch_ua_pubkey_signed> | <exch_unknown_type_reserved_kbd_bu> | <exch_unknown_type_local_kbd_bu> | <exch_unknown_type_gap_kbd_bu> | <exch_ignore> <state_kbd_bu> | <exch_debug> <state_kbd_bu> | <exch_unimplemented> <state_kbd_bu> | <exch_ext_info_late> <state_kbd_bu> | <newcompress_ok> <state_kbd_bu> | <newcompress_abort> | <rekey_ok> <state_kbd_bu> | <rekey_abort> | <exch_disconnect> | <end_enc>)
# rfc4256 §3.4 INFO_RESPONSE with one response per prompt: SUCCESS, FAILURE or another INFO_REQUEST
<exch_info_response> ::= <Client:c_ua_info_response> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <Server:s_ua_info_request> <state_kbd> | <end_enc>)
# rfc4256 §3.4 responses with wrong content (the spec makes no reaction mandatory for them, so every reply is accepted): SUCCESS, FAILURE or another INFO_REQUEST
<exch_info_response_bad> ::= <Client:c_ua_info_response_bad> <Server:s_ignore>* (<Server:s_ext_info>? <Server:s_ua_success> <state_conn> | <Server:s_ua_failure> <state_auth> | <Server:s_ua_info_request> <state_kbd> | <end_enc>)
# rfc4256 §3.4 wrong number of responses: the server MUST send a failure message (C76); no other reply is accepted
<exch_info_response_count> ::= <Client:c_ua_info_response_count> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth>)
# rfc4256 §3.4 INFO_RESPONSE for a non-existent user: never SUCCESS (C57)
<exch_info_response_bu> ::= <Client:c_ua_info_response> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_info_request> <state_kbd_bu> | <end_enc>)
# rfc4256 §3.4 wrong responses for a non-existent user (never SUCCESS, C57; every other reply of the spec is accepted)
<exch_info_response_bad_bu> ::= <Client:c_ua_info_response_bad> <Server:s_ignore>* (<Server:s_ua_failure_np> <state_auth> | <Server:s_ua_info_request> <state_kbd_bu> | <end_enc>)
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_fail_np> ::= <Server:s_ua_failure_np> <dc_state_auth>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_fail> ::= <Server:s_ua_failure> <dc_state_auth>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_succ> ::= <Server:s_ext_info>? <Server:s_ua_success> <dc_conn>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_changereq> ::= <Server:s_ua_passwd_changereq> <dc_state_auth>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_pk_ok> ::= <Server:s_ua_pk_ok> <dc_state_auth>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_info_req_bu> ::= <Server:s_ua_info_request> <dc_state_kbd_bu>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_info_req> ::= <Server:s_ua_info_request> <dc_state_kbd>
# rfc4252 §5.1 / rfc4256 §3 reply and the state it leads to, in the states of rfc8308 §3.2.1 (shared by the copies of the authentication exchanges)
<dc_gssapi_resp> ::= <Server:s_ua_gssapi_response> <dc_state_auth>
# rfc4252 §5.2 none request: FAILURE (partial success FALSE: nothing was processed, C60), or SUCCESS if no authentication is needed (C63) [in the states of rfc8308 §3.2.1]
<exch_ua_none_dc> ::= <Client:c_ua_none> <Server:s_ignore>* (<dc_fail_np> | <dc_succ> | <end_enc>)
# rfc4252 §5 non-existent user: never accepted (C57), FAILURE with partial success FALSE (C60), or disconnect [in the states of rfc8308 §3.2.1]
<exch_ua_none_bad_user_dc> ::= <Client:c_ua_none_bad_user> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §5 non-existent service: never accepted (C56): FAILURE or disconnect [in the states of rfc8308 §3.2.1]
<exch_ua_bad_service_dc> ::= <Client:c_ua_bad_service> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §5 unknown method: FAILURE (partial success FALSE) [in the states of rfc8308 §3.2.1]
<exch_ua_unknown_method_dc> ::= <Client:c_ua_unknown_method> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §8 password request with the valid password: SUCCESS, FAILURE (partial success TRUE or FALSE), or PASSWD_CHANGEREQ [in the states of rfc8308 §3.2.1]
<exch_ua_password_dc> ::= <Client:c_ua_password> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <dc_changereq> | <end_enc>)
# rfc4252 §8 wrong password: FAILURE with partial success FALSE (C60), or disconnect [in the states of rfc8308 §3.2.1]
<exch_ua_password_bad_pw_dc> ::= <Client:c_ua_password_bad_pw> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §8 password of an account whose password has expired (AsyncSSH: PasswordChangeRequired): the messages of the session do not show that the password is expired, so every reply the spec allows to a password request is accepted: SUCCESS, FAILURE, PASSWD_CHANGEREQ (C69) [in the states of rfc8308 §3.2.1]
<exch_ua_password_expired_dc> ::= <Client:c_ua_password_expired> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <dc_changereq> | <end_enc>)
# rfc4252 §8 password for a non-existent user: never accepted (C57) [in the states of rfc8308 §3.2.1]
<exch_ua_password_bad_user_dc> ::= <Client:c_ua_password_bad_user> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §8 password change request with the valid old password [in the states of rfc8308 §3.2.1]
<exch_ua_password_change_dc> ::= <Client:c_ua_password_change> <Server:s_ignore>* (<dc_fail> | <dc_succ> | <dc_changereq> | <end_enc>)
# rfc4252 §8 password change request with a wrong old password: FAILURE or PASSWD_CHANGEREQ [in the states of rfc8308 §3.2.1]
<exch_ua_password_change_bad_old_dc> ::= <Client:c_ua_password_change_bad_old> <Server:s_ignore>* (<dc_fail_np> | <dc_changereq> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive: INFO_REQUEST, FAILURE or SUCCESS (C72) [in the states of rfc8308 §3.2.1]
<exch_ua_kbdint_dc> ::= <Client:c_ua_kbdint> <Server:s_ignore>* (<dc_info_req> | <dc_fail_np> | <dc_succ> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive with submethods hint [in the states of rfc8308 §3.2.1]
<exch_ua_kbdint_submethods_dc> ::= <Client:c_ua_kbdint_submethods> <Server:s_ignore>* (<dc_info_req> | <dc_fail_np> | <dc_succ> | <end_enc>)
# rfc4256 §3.1 keyboard-interactive for a non-existent user (never SUCCESS, C57) [in the states of rfc8308 §3.2.1]
<exch_ua_kbdint_bad_user_dc> ::= <Client:c_ua_kbdint_bad_user> <Server:s_ignore>* (<dc_info_req_bu> | <dc_fail_np> | <end_enc>)
# rfc4252 §7 publickey query: PK_OK or FAILURE (C66); PK_OK shows the key acceptable: the observer remembers it and the where of USERAUTH_FAILURE (schema F) then requires partial success TRUE for the signed request of the same key (C59/C64/C67) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_dc> ::= <Client:c_ua_pubkey_query> <Server:s_ignore>* (<dc_pk_ok> | <dc_fail_np> | <end_enc>)
# rfc4252 §7 query with a key the user does not have: FAILURE, or PK_OK if the server is configured to accept the key (Apache MINA SSHD accepts every key); PK_OK for this key shows nothing about the key, so the state is the plain authentication state [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_bad_key_dc> ::= <Client:c_ua_pubkey_query_bad_key> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 unsupported public key algorithm: rejected (C65) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_unsupported_dc> ::= <Client:c_ua_pubkey_unsupported_algo> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §7 publickey request with an invalid signature: FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_bad_sig_dc> ::= <Client:c_ua_pubkey_bad_sig> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §9 hostbased request with an unknown host key: FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_hostbased_dc> ::= <Client:c_ua_hostbased> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §9 hostbased request with a wrong client host name only: FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_hostbased_bad_host_dc> ::= <Client:c_ua_hostbased_bad_host> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §9 hostbased request with a wrong client user name only: FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_hostbased_bad_cuser_dc> ::= <Client:c_ua_hostbased_bad_cuser> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §9 hostbased request with an invalid signature only: FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_hostbased_bad_sig_dc> ::= <Client:c_ua_hostbased_bad_sig> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §9 hostbased request with the configured host key and a valid signature [in the states of rfc8308 §3.2.1]
<exch_ua_hostbased_valid_dc> ::= <Client:c_ua_hostbased_valid> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ssh-ed448 key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_ed448_dc> ::= <Client:c_ua_pubkey_query_ed448> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp256 key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_ecdsa256_dc> ::= <Client:c_ua_pubkey_query_ecdsa256> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp384 key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_ecdsa384_dc> ::= <Client:c_ua_pubkey_query_ecdsa384> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ecdsa-sha2-nistp521 key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_ecdsa521_dc> ::= <Client:c_ua_pubkey_query_ecdsa521> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ssh-rsa key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_rsa_dc> ::= <Client:c_ua_pubkey_query_rsa> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc4252 §7 publickey query with an unknown ssh-dss key: FAILURE (or PK_OK from a server that accepts every key) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_dss_dc> ::= <Client:c_ua_pubkey_query_dss> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc8332 §3.2 publickey query with rsa-sha2-256 and an unknown key [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_rsa256_dc> ::= <Client:c_ua_pubkey_query_rsa256> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc8332 §3.2 publickey query with rsa-sha2-512 and an unknown key [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_rsa512_dc> ::= <Client:c_ua_pubkey_query_rsa512> <Server:s_ignore>* (<dc_fail_np> | <dc_pk_ok> | <end_enc>)
# rfc8332 §3.2 publickey query with the RSA key: PK_OK or FAILURE (the key may not be an authorized key of a server) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_query_rsa_ok256_dc> ::= <Client:c_ua_pubkey_query_rsa_ok256> <Server:s_ignore>* (<dc_pk_ok> | <dc_fail_np> | <end_enc>)
# rfc8332 §3.2 signed rsa-sha2-256 request [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_signed_rs256_dc> ::= <Client:c_ua_pubkey_signed_rs256> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <end_enc>)
# rfc8332 §3.2 signed rsa-sha2-512 request [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_signed_rs512_dc> ::= <Client:c_ua_pubkey_signed_rs512> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <end_enc>)
# rfc8332 §3.2 the signature's algorithm name differs from the request's: the server MAY apply arbitrary penalties (failure, disconnect); AsyncSSH verifies the signature with the algorithm of the blob and accepts (C121) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_rs_mismatch_dc> ::= <Client:c_ua_pubkey_rs_mismatch> <Server:s_ignore>* (<dc_succ> | <dc_fail_np> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic: FAILURE if no OID is supported (C98) [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_dc> ::= <Client:c_ua_gssapi> <Server:s_ignore>* (<dc_fail_np> | <dc_gssapi_resp> | <end_enc>)
# rfc4462 §3.2 only unsupported OIDs: the server MUST send USERAUTH_FAILURE (no other reply, C98) [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_unsupported_dc> ::= <Client:c_ua_gssapi_unsupported> <Server:s_ignore>* (<dc_fail_np>)
# rfc4462 §3.2 two OIDs: FAILURE if none is supported, else GSSAPI_RESPONSE for the first supported one [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_multi_dc> ::= <Client:c_ua_gssapi_multi> <Server:s_ignore>* (<dc_fail_np> | <dc_gssapi_resp> | <end_enc>)
# rfc4462 §3.2 no OID: no mechanism can be chosen, USERAUTH_FAILURE [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_empty_dc> ::= <Client:c_ua_gssapi_empty> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic for a non-existent user: never accepted (FAILURE) [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_bad_user_dc> ::= <Client:c_ua_gssapi_bad_user> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4252 §5 user name that is not UTF-8: the user does not exist, never accepted [in the states of rfc8308 §3.2.1]
<exch_ua_nonutf8_user_dc> ::= <Client:c_ua_nonutf8_user> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4462 §3.2 gssapi-with-mic with a user name that is not UTF-8: no reaction is mandatory (a server may convert the name), every reply to a gssapi-with-mic request is accepted (C99) [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_nonutf8_user_dc> ::= <Client:c_ua_gssapi_nonutf8_user> <Server:s_ignore>* (<dc_fail_np> | <dc_gssapi_resp> | <end_enc>)
# rfc4252 §8 password that is not UTF-8: the spec makes no reaction mandatory, so every reply to a password request is accepted (SUCCESS, FAILURE, PASSWD_CHANGEREQ, C68) [in the states of rfc8308 §3.2.1]
<exch_ua_password_nonutf8_dc> ::= <Client:c_ua_password_nonutf8> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <dc_changereq> | <end_enc>)
# rfc4252 §5 USERAUTH_REQUEST without a method name: FAILURE or disconnect [in the states of rfc8308 §3.2.1]
<exch_ua_malformed_dc> ::= <Client:c_ua_malformed> <Server:s_ignore>* (<dc_fail_np> | <end_enc>)
# rfc4462 §4 gssapi-keyex after a key exchange that was not GSS-API based: the server MUST return USERAUTH_FAILURE (no other reply is accepted, C102) [in the states of rfc8308 §3.2.1]
<exch_ua_gssapi_keyex_dc> ::= <Client:c_ua_gssapi_keyex> <Server:s_ignore>* <dc_fail_np>
# rfc4252 §7 signed publickey request with the configured key: SUCCESS, or FAILURE (after PK_OK for the same key the where of USERAUTH_FAILURE accepts only partial success TRUE: both checks of RFC 4252 §7 succeed, C64/C67) [in the states of rfc8308 §3.2.1]
<exch_ua_pubkey_signed_dc> ::= <Client:c_ua_pubkey_signed> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <end_enc>)
# rfc4256 §3.4 INFO_RESPONSE with one response per prompt: SUCCESS, FAILURE or another INFO_REQUEST [in the states of rfc8308 §3.2.1]
<exch_info_response_dc> ::= <Client:c_ua_info_response> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <dc_info_req> | <end_enc>)
# rfc4256 §3.4 responses with wrong content (the spec makes no reaction mandatory for them, so every reply is accepted): SUCCESS, FAILURE or another INFO_REQUEST [in the states of rfc8308 §3.2.1]
<exch_info_response_bad_dc> ::= <Client:c_ua_info_response_bad> <Server:s_ignore>* (<dc_succ> | <dc_fail> | <dc_info_req> | <end_enc>)
# rfc4256 §3.4 wrong number of responses: the server MUST send a failure message (C76); no other reply is accepted [in the states of rfc8308 §3.2.1]
<exch_info_response_count_dc> ::= <Client:c_ua_info_response_count> <Server:s_ignore>* (<dc_fail_np>)
# rfc4256 §3.4 INFO_RESPONSE for a non-existent user: never SUCCESS (C57) [in the states of rfc8308 §3.2.1]
<exch_info_response_bu_dc> ::= <Client:c_ua_info_response> <Server:s_ignore>* (<dc_fail_np> | <dc_info_req_bu> | <end_enc>)
# rfc4256 §3.4 wrong responses for a non-existent user (never SUCCESS, C57; every other reply of the spec is accepted) [in the states of rfc8308 §3.2.1]
<exch_info_response_bad_bu_dc> ::= <Client:c_ua_info_response_bad> <Server:s_ignore>* (<dc_fail_np> | <dc_info_req_bu> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255: UNIMPLEMENTED [in the states of rfc8308 §3.2.1]
<exch_unknown_type_local_dc> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <dc_state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 128-191: UNIMPLEMENTED [in the states of rfc8308 §3.2.1]
<exch_unknown_type_reserved_dc> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <dc_state_auth> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range: UNIMPLEMENTED [in the states of rfc8308 §3.2.1]
<exch_unknown_type_gap_dc> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <dc_state_auth> | <end_enc>)
# rfc4252 §5 authentication requests (all but the signed publickey request) in the states of rfc8308 §3.2.1
<auth_core_dc> ::= <exch_ua_none_dc> | <exch_ua_none_bad_user_dc> | <exch_ua_bad_service_dc> | <exch_ua_unknown_method_dc> | <exch_ua_password_dc> | <exch_ua_password_bad_pw_dc> | <exch_ua_password_expired_dc> | <exch_ua_password_bad_user_dc> | <exch_ua_password_change_dc> | <exch_ua_password_change_bad_old_dc> | <exch_ua_kbdint_dc> | <exch_ua_kbdint_submethods_dc> | <exch_ua_kbdint_bad_user_dc> | <exch_ua_pubkey_query_dc> | <exch_ua_pubkey_query_bad_key_dc> | <exch_ua_pubkey_unsupported_dc> | <exch_ua_pubkey_bad_sig_dc> | <exch_ua_hostbased_dc> | <exch_ua_hostbased_bad_host_dc> | <exch_ua_hostbased_bad_cuser_dc> | <exch_ua_hostbased_bad_sig_dc> | <exch_ua_hostbased_valid_dc> | <exch_ua_pubkey_query_ed448_dc> | <exch_ua_pubkey_query_ecdsa256_dc> | <exch_ua_pubkey_query_ecdsa384_dc> | <exch_ua_pubkey_query_ecdsa521_dc> | <exch_ua_pubkey_query_rsa_dc> | <exch_ua_pubkey_query_dss_dc> | <exch_ua_pubkey_query_rsa256_dc> | <exch_ua_pubkey_query_rsa512_dc> | <exch_ua_pubkey_query_rsa_ok256_dc> | <exch_ua_pubkey_signed_rs256_dc> | <exch_ua_pubkey_signed_rs512_dc> | <exch_ua_pubkey_rs_mismatch_dc> | <exch_ua_gssapi_dc> | <exch_ua_gssapi_unsupported_dc> | <exch_ua_gssapi_multi_dc> | <exch_ua_gssapi_empty_dc> | <exch_ua_gssapi_bad_user_dc> | <exch_ua_nonutf8_user_dc> | <exch_ua_gssapi_nonutf8_user_dc> | <exch_ua_password_nonutf8_dc> | <exch_ua_malformed_dc> | <exch_ua_gssapi_keyex_dc>
# rfc8308 §3.2.1 the authentication state of a client that offered delay-compression (rfc4252 §5, same requests as <state_auth>): no key re-exchange before USERAUTH_SUCCESS (the breaker is <dc_rekey_brk_auth>)
<dc_state_auth> ::= <unsol>* (<auth_core_dc> | <exch_ua_pubkey_signed_dc> | <exch_unknown_type_local_dc> | <exch_unknown_type_reserved_dc> | <exch_unknown_type_gap_dc> | <dc_rekey_brk_auth> | <exch_ignore> <dc_state_auth> | <exch_debug> <dc_state_auth> | <exch_unimplemented> <dc_state_auth> | <exch_disconnect> | <end_enc>)
# rfc4256 §3.2 / rfc8308 §3.2.1 one information request outstanding, in the states of a client that offered delay-compression
<dc_state_kbd> ::= <unsol>* (<exch_info_response_dc> | <exch_info_response_bad_dc> | <exch_info_response_count_dc> | <auth_core_dc> | <exch_ua_pubkey_signed_dc> | <dc_rekey_brk_kbd> | <exch_ignore> <dc_state_kbd> | <exch_debug> <dc_state_kbd> | <exch_unimplemented> <dc_state_kbd> | <exch_disconnect> | <end_enc>)
# rfc4256 §3.2 / rfc8308 §3.2.1 information request outstanding for a non-existent user, in the states of a client that offered delay-compression
<dc_state_kbd_bu> ::= <unsol>* (<exch_info_response_bu_dc> | <exch_info_response_bad_bu_dc> | <auth_core_dc> | <exch_ua_pubkey_signed_dc> | <dc_rekey_brk_kbd_bu> | <exch_ignore> <dc_state_kbd_bu> | <exch_debug> <dc_state_kbd_bu> | <exch_unimplemented> <dc_state_kbd_bu> | <exch_disconnect> | <end_enc>)
# rfc8308 §3.2.1 breaker: as <dc_rekey_brk_service>, in the keyboard-interactive state
<dc_rekey_brk_kbd> ::= <rekey_ok> <dc_state_kbd> | <rekey_abort>
# rfc8308 §3.2.1 breaker: as <dc_rekey_brk_service>, in the keyboard-interactive state of a non-existent user
<dc_rekey_brk_kbd_bu> ::= <rekey_ok> <dc_state_kbd_bu> | <rekey_abort>
# rfc4254 §4 authenticated, connection service running; no channel open
<state_conn> ::= <unsol>* (<conn_choice> | <break_conn> | <end_enc>)
# rfc4254 §4/§5.1 global requests and channel opening
<conn_choice> ::= <exch_chan_open_session> | <exch_chan_open_reuse> | <exch_chan_open_direct> | <exch_chan_open_unknown> | <exch_global_forward> | <exch_global_forward_any> | <exch_global_forward_nr> | <exch_global_cancel> | <exch_global_cancel_nr> | <exch_global_cancel_bad> | <exch_global_unknown> | <exch_global_unknown_noreply> | <exch_ua_after_success> | <exch_unknown_type_local_c> | <exch_unknown_type_reserved_c> | <exch_unknown_type_gap_c> | <newcompress_use> <state_conn> | <exch_ignore> <state_conn> | <exch_debug> <state_conn> | <exch_unimplemented> <state_conn> | <exch_ext_info_late> <state_conn> | <newcompress_ok> <state_conn> | <newcompress_abort> | <rekey_ok> <state_conn> | <rekey_abort> | <exch_disconnect> | <exch_disconnect_zero> | <exch_disconnect_then_data>
# rfc4253 §6/§7/§9 requests that break a mandatory requirement of the transport layer (each its own exchange)
<break_conn> ::= <exch_enc_bad_pad> | <exch_enc_bad_align> | <exch_enc_bad_clear> | <exch_enc_bad_tag> | <exch_enc_bad_tag_short> | <exch_rekey_bad_empty_name> | <exch_rekey_bad_space> | <exch_rekey_bad_nonascii> | <exch_rekey_bad_nul> | <exch_rekey_bad_ctl> | <exch_rekey_bad_del> | <exch_rekey_bad_long> | <exch_rekey_bad_two_at> | <exch_rekey_bad_bad_domain> | <exch_rekey_bad_ext_info_s> | <exch_rekey_bad_empty_list> | <exch_rekey_bad_arcfour> | <exch_rekey_bad_aead_mac> | <exch_rekey_bad_reserved> | <exch_rekey_bad_aead_cipher> | <exch_rekey_unflagged_guess> | <exch_rekey_second_kexinit> | <exch_rekey_true_noguess> | <exch_rekey_bad_qc_len> | <exch_rekey_bad_qc_off_curve> | <exch_rekey_bad_qc_low_order> | <exch_rekey_bad_e_zero> | <exch_rekey_bad_e_one> | <exch_rekey_bad_e_pm1> | <exch_rekey_bad_e_ge_p> | <exch_rekey_bad_e_zero_nonmin> | <exch_rekey_bad_e_extra_zero> | <exch_rekey_bad_e_msb_set> | <exch_rekey_wrong_method> | <exch_rekey_bad_service> | <exch_rekey_bad_layer> | <exch_rekey_bad_layer_conn> | <exch_rekey_unknown_type> | <exch_rekey_gex_bad_e>
# rfc5647 §7.2 padding of less than 4 octets: the server ignores the IGNORE message or disconnects; the state after it is <state_conn> (the server may also close the connection: <end_enc>)
<exch_enc_bad_pad> ::= <Client:c_enc_bad_pad> <state_conn>
# rfc5647 §7.2 plaintext that is no multiple of 16 octets: the server ignores the IGNORE message or disconnects; the server's answer leads to <state_conn>, silence to the sync request, a close ends the session
<exch_enc_bad_align> ::= <Client:c_enc_bad_align> (<unsol> <state_conn> | <exch_sync_after_align> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §6.3 unencrypted body: the mac check fails and the server disconnects; the server's answer leads to <state_conn>, silence to the sync request, a close ends the session
<exch_enc_bad_clear> ::= <Client:c_enc_bad_clear> (<unsol> <state_conn> | <exch_sync_after_align> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §6.4 wrong mac: the server disconnects; the server's answer leads to <state_conn>, silence to the sync request, a close ends the session
<exch_enc_bad_tag> ::= <Client:c_enc_bad_tag> (<unsol> <state_conn> | <exch_sync_after_align> | <end_enc> | <Client:c_disconnect>)
# rfc5647 §6.3 tag of 8 octets: the server takes the next octets for the rest of the tag, the mac check fails and it disconnects
<exch_enc_bad_tag_short> ::= <Client:c_enc_bad_tag_short> <Client:c_ignore> (<end_enc> | <Client:c_disconnect>)
# rfc4253 §11.4 unrecognized message type 192-255: UNIMPLEMENTED
<exch_unknown_type_local_c> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_conn> | <end_enc>)
# rfc4253 §11.4 sync request after a packet that broke the packet alignment: a server in sync answers UNIMPLEMENTED; a server that waits for the rest of the broken packet stays silent (the client then disconnects) or closes
<exch_sync_after_align> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_conn> | <end_enc> | <Client:c_disconnect>)
# rfc4253 §11.4 unrecognized message type inside a layer range: UNIMPLEMENTED
<exch_unknown_type_gap_c> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_conn> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 128-191: UNIMPLEMENTED
<exch_unknown_type_reserved_c> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_conn> | <end_enc>)
# TODO: rfc4252 §5.1 several authentication requests sent without waiting for the responses (nearest <exch_ua_after_success>, <auth_core>): Fandango sends a planned client message only after it has waited the planned-message timeout of the driver for a message of the server, so a second request goes out after the server's answer to the first has arrived (every tested server answers within milliseconds): the derived order is the answer between the requests, and a grammar that plans two requests in a row meets the first answer where it expects the second request (UNEXPECTED_PARTY without an expected nonterminal, or PARAMETER_DERIVATION). The pipelined order needs the time between two messages, which the test setup cannot provide (Fandango's timers are the session's only clock).
# rfc4252 §5.1 a USERAUTH_REQUEST of any method sent after USERAUTH_SUCCESS (none, password, keyboard-interactive, publickey query, hostbased, gssapi-with-mic, an unknown method)
<ua_req_after> ::= <Client:c_ua_none> | <Client:c_ua_password> | <Client:c_ua_kbdint> | <Client:c_ua_pubkey_query> | <Client:c_ua_hostbased> | <Client:c_ua_gssapi> | <Client:c_ua_unknown_method>
# rfc4252 §5.1 an authentication request of any method after SUCCESS SHOULD be silently ignored: silence or FAILURE (never a second SUCCESS); sent in <state_conn>, and in the channel states as <exch_ua_after_success_chan> etc.
<exch_ua_after_success> ::= <ua_req_after> <unsol>* (<Server:s_ua_failure_np> <state_conn> | <conn_choice> | <break_conn> | <end_enc>)
# rfc4254 §5.1 open a session channel: OPEN_CONFIRMATION or OPEN_FAILURE
<exch_chan_open_session> ::= <Client:c_chan_open_session> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan> | <Server:s_chan_open_fail> <state_conn> | <end_enc>)
# rfc4254 §5.3 open a session channel under the number of a closed channel: OPEN_CONFIRMATION or OPEN_FAILURE
<exch_chan_open_reuse> ::= <Client:c_chan_open_session_reuse> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan> | <Server:s_chan_open_fail> <state_conn> | <end_enc>)
# rfc4254 §7.2 open a direct-tcpip channel
<exch_chan_open_direct> ::= <Client:c_chan_open_direct> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_conn> | <end_enc>)
# rfc4254 §5.1 unknown channel type: OPEN_FAILURE
<exch_chan_open_unknown> ::= <Client:c_chan_open_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_fail_unknown> <state_conn> | <end_enc>)
# rfc4254 §7.1 tcpip-forward: REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward> ::= <Client:c_global_tcpip_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_conn> | <Server:s_request_failure> <state_conn> | <end_enc>)
# rfc4254 §7.1 tcpip-forward with every address form
<exch_global_forward_any> ::= <Client:c_global_tcpip_forward_any> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_conn> | <Server:s_request_failure> <state_conn> | <end_enc>)
# rfc4254 §7.1 tcpip-forward with want reply FALSE: no response; the position behind it is between two exchanges, so the server may send a message of its own there (a forwarded-tcpip CHANNEL_OPEN of MINA for a connection to the new forwarding arrives about 2 s later, while Fandango plans the next request). The next request is one with a mandatory answer (an unknown global request: REQUEST_FAILURE), so that the session stays synchronized and a server that answers the request without want reply (Dropbear: REQUEST_SUCCESS) shows at the same position in every state
<exch_global_forward_nr> ::= <Client:c_global_tcpip_forward_nr> <unsol>* <exch_global_unknown>
# rfc4254 §7.1 cancel-tcpip-forward of the forwarding of the session
<exch_global_cancel> ::= <Client:c_global_cancel_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_conn> | <Server:s_request_failure> <state_conn> | <end_enc>)
# rfc4254 §7.1 cancel-tcpip-forward with want reply FALSE: no response
<exch_global_cancel_nr> ::= <Client:c_global_cancel_forward_nr> <state_conn>
# rfc4254 §7.1 cancel-tcpip-forward of a forwarding that does not exist
<exch_global_cancel_bad> ::= <Client:c_global_cancel_forward_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_conn> | <Server:s_request_failure> <state_conn> | <end_enc>)
# rfc4254 §4 unknown global request: REQUEST_FAILURE
<exch_global_unknown> ::= <Client:c_global_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_failure> <state_conn> | <end_enc>)
# rfc4254 §4 want reply FALSE: no response (errata 8764, C79)
<exch_global_unknown_noreply> ::= <Client:c_global_unknown_noreply> <state_conn>
# rfc4254 §5.2/§5.3/§6.8/§6.10 messages of the server on a channel of its own initiative (data, window adjust, exit status, exit signal, xon-xoff, other requests, eof)
<srv_chan> ::= <Server:s_chan_data> | <Server:s_chan_ext_data> | <Server:s_chan_window_adjust> | <Server:s_creq_exit_status> | <Server:s_creq_exit_signal> | <Server:s_creq_xonxoff> | <Server:s_creq_other_nr> | <Server:s_creq_other_wr> <Client:c_chan_failure> | <Server:s_chan_eof>
# rfc4254 §5 / rfc4253 §11 messages of the server on its own initiative while a channel is open
<unsol_chan> ::= <unsol> | <srv_chan>
# rfc4254 §5.1 a second session channel is opened while the first one is open (channels are independent, own numbers); later requests address the newest channel
<exch_chan_open_second> ::= <Client:c_chan_open_session> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan> | <Server:s_chan_open_fail> <state_chan> | <end_enc>)
# rfc4254 §7.2 a direct-tcpip channel while a channel is open (state <state_chan>)
<exch_chan_open_direct_chan> ::= <Client:c_chan_open_direct> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_chan> | <end_enc>)
# rfc4254 §5.1 a channel of an unknown type while a channel is open (state <state_chan>): OPEN_FAILURE
<exch_chan_open_unknown_chan> ::= <Client:c_chan_open_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_fail_unknown> <state_chan> | <end_enc>)
# rfc4254 §5.2 CHANNEL_EXTENDED_DATA of the client in state <state_chan> (the spec defines no reply: the server may ignore it or disconnect; Apache MINA SSHD answers an unassigned or private data_type_code with CHANNEL_FAILURE, which is accepted here)
<exch_ext_data_chan> ::= <Client:c_chan_ext_data> <Server:s_chan_failure>? <state_chan>
# rfc4254 §4/§7.1 global request c_global_tcpip_forward while a channel is open (state <state_chan>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_chan> ::= <Client:c_global_tcpip_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan> | <Server:s_request_failure> <state_chan> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward_any while a channel is open (state <state_chan>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_any_chan> ::= <Client:c_global_tcpip_forward_any> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan> | <Server:s_request_failure> <state_chan> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward while a channel is open (state <state_chan>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_chan> ::= <Client:c_global_cancel_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan> | <Server:s_request_failure> <state_chan> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward_bad while a channel is open (state <state_chan>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_bad_chan> ::= <Client:c_global_cancel_forward_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan> | <Server:s_request_failure> <state_chan> | <end_enc>)
# rfc4254 §4 global request c_global_tcpip_forward_nr with want reply FALSE while a channel is open (state <state_chan>): no response; followed by a request with a mandatory answer, see exch_global_forward_nr
<exch_global_forward_nr_chan> ::= <Client:c_global_tcpip_forward_nr> <unsol_chan>* <exch_global_unknown_chan>
# rfc4254 §4 global request c_global_cancel_forward_nr with want reply FALSE while a channel is open (state <state_chan>): no response
<exch_global_cancel_nr_chan> ::= <Client:c_global_cancel_forward_nr> <state_chan>
# rfc4254 §4 global request c_global_unknown_noreply with want reply FALSE while a channel is open (state <state_chan>): no response
<exch_global_unknown_noreply_chan> ::= <Client:c_global_unknown_noreply> <state_chan>
# rfc4252 §5.1 an authentication request of any method after SUCCESS while a channel is open (state <state_chan>): silently ignored (silence) or FAILURE, never a second SUCCESS
<exch_ua_after_success_chan> ::= <ua_req_after> <Server:s_ua_failure_np>? <state_chan>
# rfc4254 §4 unknown global request while a channel is open (state <state_chan>): REQUEST_FAILURE
<exch_global_unknown_chan> ::= <Client:c_global_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_failure> <state_chan> | <end_enc>)
# rfc4254 §4/§5 further requests, channels and global requests in state <state_chan>
<chan_more_chan> ::= <exch_chan_open_direct_chan> | <exch_chan_open_unknown_chan> | <exch_ext_data_chan> | <exch_global_forward_chan> | <exch_global_forward_any_chan> | <exch_global_cancel_chan> | <exch_global_cancel_bad_chan> | <exch_global_forward_nr_chan> | <exch_global_cancel_nr_chan> | <exch_global_unknown_noreply_chan> | <exch_ua_after_success_chan> | <exch_global_unknown_chan>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_chan>: UNIMPLEMENTED
<exch_unknown_type_reserved_chan> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_chan>: UNIMPLEMENTED
<exch_unknown_type_local_chan> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_chan>: UNIMPLEMENTED
<exch_unknown_type_gap_chan> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan> | <end_enc>)
# rfc4254 §5.2 channel open (data transfer under flow control)
<state_chan> ::= <unsol_chan>* (<end_enc> | <exch_pty> | <exch_pty_nr> | <exch_pty_nomodes> | <exch_env> | <exch_env_nr> | <exch_x11> | <exch_x11_nr> | <exch_x11_bad_cookie> | <exch_shell> | <exch_shell_nr> | <exch_exec> | <exch_exec_nr> | <exch_subsystem> | <exch_subsystem_nr> | <exch_subsystem_bad> | <exch_winch> | <exch_xonxoff> | <exch_signal> | <exch_break> | <exch_break_nr> | <exch_creq_unknown> | <exch_creq_unknown_nr> | <exch_chan_open_second> | <chan_more_chan> | <exch_data> | <exch_data_huge2> | <exch_data_over> | <exch_window_adjust> | <exch_window_overflow> | <exch_eof> | <exch_close> | <exch_srv_close> | <exch_unknown_type_reserved_chan> | <exch_unknown_type_local_chan> | <exch_unknown_type_gap_chan> | <newcompress_use> <state_chan> | <exch_ignore> <state_chan> | <exch_debug> <state_chan> | <exch_unimplemented> <state_chan> | <exch_ext_info_late> <state_chan> | <newcompress_ok> <state_chan> | <newcompress_abort> | <rekey_ok> <state_chan> | <rekey_abort> | <exch_disconnect>)
# rfc4254 §5.4 env request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_env_chan_run> ::= <Client:c_creq_env> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 unknown request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_unknown_chan_run> ::= <Client:c_creq_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 pty request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_chan_run> ::= <Client:c_creq_pty> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 pty_nomodes request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_nomodes_chan_run> ::= <Client:c_creq_pty_nomodes> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 x11 request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_chan_run> ::= <Client:c_creq_x11> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 x11_bad_cookie request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_bad_cookie_chan_run> ::= <Client:c_creq_x11_bad_cookie> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 shell request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_shell_chan_run> ::= <Client:c_creq_shell> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 exec request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_exec_chan_run> ::= <Client:c_creq_exec> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 subsystem request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_chan_run> ::= <Client:c_creq_subsystem> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 subsystem_bad request on the open channel (state <state_chan_run>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_bad_chan_run> ::= <Client:c_creq_subsystem_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.4 break request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_break_nr_chan_run> ::= <Client:c_creq_break_nr> <state_chan_run>
# rfc4254 §5.4 env request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_env_nr_chan_run> ::= <Client:c_creq_env_nr> <state_chan_run>
# rfc4254 §5.4 unknown request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_unknown_nr_chan_run> ::= <Client:c_creq_unknown_nr> <state_chan_run>
# rfc4254 §5.4 pty request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_pty_nr_chan_run> ::= <Client:c_creq_pty_nr> <state_chan_run>
# rfc4254 §5.4 x11 request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_x11_nr_chan_run> ::= <Client:c_creq_x11_nr> <state_chan_run>
# rfc4254 §5.4 shell request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_shell_nr_chan_run> ::= <Client:c_creq_shell_nr> <state_chan_run>
# rfc4254 §5.4 exec request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_exec_nr_chan_run> ::= <Client:c_creq_exec_nr> <state_chan_run>
# rfc4254 §5.4 subsystem request with want reply FALSE on the open channel (state <state_chan_run>): no response
<exch_subsystem_nr_chan_run> ::= <Client:c_creq_subsystem_nr> <state_chan_run>
# rfc4254 §7.2 a direct-tcpip channel while a channel is open (state <state_chan_run>)
<exch_chan_open_direct_chan_run> ::= <Client:c_chan_open_direct> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_chan_run> | <end_enc>)
# rfc4254 §5.1 a channel of an unknown type while a channel is open (state <state_chan_run>): OPEN_FAILURE
<exch_chan_open_unknown_chan_run> ::= <Client:c_chan_open_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_fail_unknown> <state_chan_run> | <end_enc>)
# rfc4254 §5.2 CHANNEL_EXTENDED_DATA of the client in state <state_chan_run> (the spec defines no reply: the server may ignore it or disconnect; Apache MINA SSHD answers an unassigned or private data_type_code with CHANNEL_FAILURE, which is accepted here)
<exch_ext_data_chan_run> ::= <Client:c_chan_ext_data> <Server:s_chan_failure>? <state_chan_run>
# rfc4254 §5.1 a further session channel while a channel is open (state <state_chan_run>)
<exch_chan_open_second_chan_run> ::= <Client:c_chan_open_session> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_run> | <Server:s_chan_open_fail> <state_chan_run> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward while a channel is open (state <state_chan_run>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_chan_run> ::= <Client:c_global_tcpip_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_run> | <Server:s_request_failure> <state_chan_run> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward_any while a channel is open (state <state_chan_run>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_any_chan_run> ::= <Client:c_global_tcpip_forward_any> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_run> | <Server:s_request_failure> <state_chan_run> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward while a channel is open (state <state_chan_run>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_chan_run> ::= <Client:c_global_cancel_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_run> | <Server:s_request_failure> <state_chan_run> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward_bad while a channel is open (state <state_chan_run>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_bad_chan_run> ::= <Client:c_global_cancel_forward_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_run> | <Server:s_request_failure> <state_chan_run> | <end_enc>)
# rfc4254 §4 global request c_global_tcpip_forward_nr with want reply FALSE while a channel is open (state <state_chan_run>): no response; followed by a request with a mandatory answer, see exch_global_forward_nr
<exch_global_forward_nr_chan_run> ::= <Client:c_global_tcpip_forward_nr> <unsol_chan>* <exch_global_unknown_chan_run>
# rfc4254 §4 global request c_global_cancel_forward_nr with want reply FALSE while a channel is open (state <state_chan_run>): no response
<exch_global_cancel_nr_chan_run> ::= <Client:c_global_cancel_forward_nr> <state_chan_run>
# rfc4254 §4 global request c_global_unknown_noreply with want reply FALSE while a channel is open (state <state_chan_run>): no response
<exch_global_unknown_noreply_chan_run> ::= <Client:c_global_unknown_noreply> <state_chan_run>
# rfc4252 §5.1 an authentication request of any method after SUCCESS while a channel is open (state <state_chan_run>): silently ignored (silence) or FAILURE, never a second SUCCESS
<exch_ua_after_success_chan_run> ::= <ua_req_after> <Server:s_ua_failure_np>? <state_chan_run>
# rfc4254 §4 unknown global request while a channel is open (state <state_chan_run>): REQUEST_FAILURE
<exch_global_unknown_chan_run> ::= <Client:c_global_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_failure> <state_chan_run> | <end_enc>)
# rfc4254 §4/§5 further requests, channels and global requests in state <state_chan_run>
<chan_more_chan_run> ::= <exch_env_chan_run> | <exch_unknown_chan_run> | <exch_pty_chan_run> | <exch_pty_nomodes_chan_run> | <exch_x11_chan_run> | <exch_x11_bad_cookie_chan_run> | <exch_shell_chan_run> | <exch_exec_chan_run> | <exch_subsystem_chan_run> | <exch_subsystem_bad_chan_run> | <exch_break_nr_chan_run> | <exch_env_nr_chan_run> | <exch_unknown_nr_chan_run> | <exch_pty_nr_chan_run> | <exch_x11_nr_chan_run> | <exch_shell_nr_chan_run> | <exch_exec_nr_chan_run> | <exch_subsystem_nr_chan_run> | <exch_chan_open_direct_chan_run> | <exch_chan_open_unknown_chan_run> | <exch_ext_data_chan_run> | <exch_chan_open_second_chan_run> | <exch_global_forward_chan_run> | <exch_global_forward_any_chan_run> | <exch_global_cancel_chan_run> | <exch_global_cancel_bad_chan_run> | <exch_global_forward_nr_chan_run> | <exch_global_cancel_nr_chan_run> | <exch_global_unknown_noreply_chan_run> | <exch_ua_after_success_chan_run> | <exch_global_unknown_chan_run>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_chan_run>: UNIMPLEMENTED
<exch_unknown_type_reserved_chan_run> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_run> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_chan_run>: UNIMPLEMENTED
<exch_unknown_type_local_chan_run> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_run> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_chan_run>: UNIMPLEMENTED
<exch_unknown_type_gap_chan_run> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_run> | <end_enc>)
# rfc4254 §6.5 a program runs on the channel
<state_chan_run> ::= <unsol_chan>* (<end_enc> | <chan_more_chan_run> | <exch_winch_run> | <exch_signal_run> | <exch_xonxoff_run> | <exch_break_run> | <exch_data_run> | <exch_data_big> | <exch_data_huge> | <exch_data_over_run> | <exch_window_adjust_run> | <exch_window_overflow_run> | <exch_eof> | <exch_close> | <exch_srv_close> | <exch_unknown_type_reserved_chan_run> | <exch_unknown_type_local_chan_run> | <exch_unknown_type_gap_chan_run> | <newcompress_use> <state_chan_run> | <exch_ignore> <state_chan_run> | <exch_debug> <state_chan_run> | <exch_unimplemented> <state_chan_run> | <exch_ext_info_late> <state_chan_run> | <newcompress_ok> <state_chan_run> | <newcompress_abort> | <rekey_ok> <state_chan_run> | <rekey_abort> | <exch_disconnect>)
# rfc4254 §5.4 env request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_env_chan_data> ::= <Client:c_creq_env> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 unknown request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_unknown_chan_data> ::= <Client:c_creq_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 pty request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_chan_data> ::= <Client:c_creq_pty> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 pty_nomodes request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_nomodes_chan_data> ::= <Client:c_creq_pty_nomodes> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 x11 request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_chan_data> ::= <Client:c_creq_x11> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 x11_bad_cookie request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_bad_cookie_chan_data> ::= <Client:c_creq_x11_bad_cookie> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 shell request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_shell_chan_data> ::= <Client:c_creq_shell> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 exec request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_exec_chan_data> ::= <Client:c_creq_exec> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 subsystem request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_chan_data> ::= <Client:c_creq_subsystem> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 subsystem_bad request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_bad_chan_data> ::= <Client:c_creq_subsystem_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 break request on the open channel (state <state_chan_data>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_break_chan_data> ::= <Client:c_creq_break> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_data> | <Server:s_chan_failure> <state_chan_data> | <end_enc>)
# rfc4254 §5.4 break request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_break_nr_chan_data> ::= <Client:c_creq_break_nr> <state_chan_data>
# rfc4254 §5.4 env request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_env_nr_chan_data> ::= <Client:c_creq_env_nr> <state_chan_data>
# rfc4254 §5.4 unknown request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_unknown_nr_chan_data> ::= <Client:c_creq_unknown_nr> <state_chan_data>
# rfc4254 §5.4 pty request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_pty_nr_chan_data> ::= <Client:c_creq_pty_nr> <state_chan_data>
# rfc4254 §5.4 x11 request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_x11_nr_chan_data> ::= <Client:c_creq_x11_nr> <state_chan_data>
# rfc4254 §5.4 shell request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_shell_nr_chan_data> ::= <Client:c_creq_shell_nr> <state_chan_data>
# rfc4254 §5.4 exec request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_exec_nr_chan_data> ::= <Client:c_creq_exec_nr> <state_chan_data>
# rfc4254 §5.4 subsystem request with want reply FALSE on the open channel (state <state_chan_data>): no response
<exch_subsystem_nr_chan_data> ::= <Client:c_creq_subsystem_nr> <state_chan_data>
# rfc4254 §7.2 a direct-tcpip channel while a channel is open (state <state_chan_data>)
<exch_chan_open_direct_chan_data> ::= <Client:c_chan_open_direct> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_chan_data> | <end_enc>)
# rfc4254 §5.1 a channel of an unknown type while a channel is open (state <state_chan_data>): OPEN_FAILURE
<exch_chan_open_unknown_chan_data> ::= <Client:c_chan_open_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_fail_unknown> <state_chan_data> | <end_enc>)
# rfc4254 §5.2 CHANNEL_EXTENDED_DATA of the client in state <state_chan_data> (the spec defines no reply: the server may ignore it or disconnect; Apache MINA SSHD answers an unassigned or private data_type_code with CHANNEL_FAILURE, which is accepted here)
<exch_ext_data_chan_data> ::= <Client:c_chan_ext_data> <Server:s_chan_failure>? <state_chan_data>
# rfc4254 §5.1 a further session channel while a channel is open (state <state_chan_data>)
<exch_chan_open_second_chan_data> ::= <Client:c_chan_open_session> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_chan_data> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward while a channel is open (state <state_chan_data>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_chan_data> ::= <Client:c_global_tcpip_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_data> | <Server:s_request_failure> <state_chan_data> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward_any while a channel is open (state <state_chan_data>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_any_chan_data> ::= <Client:c_global_tcpip_forward_any> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_data> | <Server:s_request_failure> <state_chan_data> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward while a channel is open (state <state_chan_data>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_chan_data> ::= <Client:c_global_cancel_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_data> | <Server:s_request_failure> <state_chan_data> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward_bad while a channel is open (state <state_chan_data>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_bad_chan_data> ::= <Client:c_global_cancel_forward_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_data> | <Server:s_request_failure> <state_chan_data> | <end_enc>)
# rfc4254 §4 global request c_global_tcpip_forward_nr with want reply FALSE while a channel is open (state <state_chan_data>): no response; followed by a request with a mandatory answer, see exch_global_forward_nr
<exch_global_forward_nr_chan_data> ::= <Client:c_global_tcpip_forward_nr> <unsol_chan>* <exch_global_unknown_chan_data>
# rfc4254 §4 global request c_global_cancel_forward_nr with want reply FALSE while a channel is open (state <state_chan_data>): no response
<exch_global_cancel_nr_chan_data> ::= <Client:c_global_cancel_forward_nr> <state_chan_data>
# rfc4254 §4 global request c_global_unknown_noreply with want reply FALSE while a channel is open (state <state_chan_data>): no response
<exch_global_unknown_noreply_chan_data> ::= <Client:c_global_unknown_noreply> <state_chan_data>
# rfc4252 §5.1 an authentication request of any method after SUCCESS while a channel is open (state <state_chan_data>): silently ignored (silence) or FAILURE, never a second SUCCESS
<exch_ua_after_success_chan_data> ::= <ua_req_after> <Server:s_ua_failure_np>? <state_chan_data>
# rfc4254 §4 unknown global request while a channel is open (state <state_chan_data>): REQUEST_FAILURE
<exch_global_unknown_chan_data> ::= <Client:c_global_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_failure> <state_chan_data> | <end_enc>)
# rfc4254 §4/§5 further requests, channels and global requests in state <state_chan_data>
<chan_more_chan_data> ::= <exch_env_chan_data> | <exch_unknown_chan_data> | <exch_pty_chan_data> | <exch_pty_nomodes_chan_data> | <exch_x11_chan_data> | <exch_x11_bad_cookie_chan_data> | <exch_shell_chan_data> | <exch_exec_chan_data> | <exch_subsystem_chan_data> | <exch_subsystem_bad_chan_data> | <exch_break_chan_data> | <exch_break_nr_chan_data> | <exch_env_nr_chan_data> | <exch_unknown_nr_chan_data> | <exch_pty_nr_chan_data> | <exch_x11_nr_chan_data> | <exch_shell_nr_chan_data> | <exch_exec_nr_chan_data> | <exch_subsystem_nr_chan_data> | <exch_chan_open_direct_chan_data> | <exch_chan_open_unknown_chan_data> | <exch_ext_data_chan_data> | <exch_chan_open_second_chan_data> | <exch_global_forward_chan_data> | <exch_global_forward_any_chan_data> | <exch_global_cancel_chan_data> | <exch_global_cancel_bad_chan_data> | <exch_global_forward_nr_chan_data> | <exch_global_cancel_nr_chan_data> | <exch_global_unknown_noreply_chan_data> | <exch_ua_after_success_chan_data> | <exch_global_unknown_chan_data>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_chan_data>: UNIMPLEMENTED
<exch_unknown_type_reserved_chan_data> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_data> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_chan_data>: UNIMPLEMENTED
<exch_unknown_type_local_chan_data> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_data> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_chan_data>: UNIMPLEMENTED
<exch_unknown_type_gap_chan_data> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_data> | <end_enc>)
# rfc4254 §7.2 direct-tcpip channel open
<state_chan_data> ::= <unsol_chan>* (<end_enc> | <chan_more_chan_data> | <exch_data_d> | <exch_data_over_d> | <exch_window_adjust_d> | <exch_window_overflow_d> | <exch_winch_d> | <exch_signal_d> | <exch_xonxoff_d> | <exch_eof> | <exch_close> | <exch_srv_close> | <exch_unknown_type_reserved_chan_data> | <exch_unknown_type_local_chan_data> | <exch_unknown_type_gap_chan_data> | <newcompress_use> <state_chan_data> | <exch_ignore> <state_chan_data> | <exch_debug> <state_chan_data> | <exch_unimplemented> <state_chan_data> | <exch_ext_info_late> <state_chan_data> | <newcompress_ok> <state_chan_data> | <newcompress_abort> | <rekey_ok> <state_chan_data> | <rekey_abort> | <exch_disconnect>)
# rfc4254 §5.4 env request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_env_chan_eof> ::= <Client:c_creq_env> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 break request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_break_chan_eof> ::= <Client:c_creq_break> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 unknown request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_unknown_chan_eof> ::= <Client:c_creq_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 pty request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_chan_eof> ::= <Client:c_creq_pty> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 pty_nomodes request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty_nomodes_chan_eof> ::= <Client:c_creq_pty_nomodes> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 x11 request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_chan_eof> ::= <Client:c_creq_x11> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 x11_bad_cookie request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_x11_bad_cookie_chan_eof> ::= <Client:c_creq_x11_bad_cookie> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 shell request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_shell_chan_eof> ::= <Client:c_creq_shell> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 exec request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_exec_chan_eof> ::= <Client:c_creq_exec> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 subsystem request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_chan_eof> ::= <Client:c_creq_subsystem> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 subsystem_bad request on the open channel (state <state_chan_eof>): CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_subsystem_bad_chan_eof> ::= <Client:c_creq_subsystem_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_eof> | <Server:s_chan_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §5.4 break request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_break_nr_chan_eof> ::= <Client:c_creq_break_nr> <state_chan_eof>
# rfc4254 §5.4 env request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_env_nr_chan_eof> ::= <Client:c_creq_env_nr> <state_chan_eof>
# rfc4254 §5.4 unknown request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_unknown_nr_chan_eof> ::= <Client:c_creq_unknown_nr> <state_chan_eof>
# rfc4254 §5.4 pty request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_pty_nr_chan_eof> ::= <Client:c_creq_pty_nr> <state_chan_eof>
# rfc4254 §5.4 x11 request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_x11_nr_chan_eof> ::= <Client:c_creq_x11_nr> <state_chan_eof>
# rfc4254 §5.4 shell request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_shell_nr_chan_eof> ::= <Client:c_creq_shell_nr> <state_chan_eof>
# rfc4254 §5.4 exec request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_exec_nr_chan_eof> ::= <Client:c_creq_exec_nr> <state_chan_eof>
# rfc4254 §5.4 subsystem request with want reply FALSE on the open channel (state <state_chan_eof>): no response
<exch_subsystem_nr_chan_eof> ::= <Client:c_creq_subsystem_nr> <state_chan_eof>
# rfc4254 §7.2 a direct-tcpip channel while a channel is open (state <state_chan_eof>)
<exch_chan_open_direct_chan_eof> ::= <Client:c_chan_open_direct> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_data> | <Server:s_chan_open_fail> <state_chan_eof> | <end_enc>)
# rfc4254 §5.1 a channel of an unknown type while a channel is open (state <state_chan_eof>): OPEN_FAILURE
<exch_chan_open_unknown_chan_eof> ::= <Client:c_chan_open_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_fail_unknown> <state_chan_eof> | <end_enc>)
# rfc4254 §5.2 CHANNEL_EXTENDED_DATA of the client in state <state_chan_eof> (the spec defines no reply: the server may ignore it or disconnect; Apache MINA SSHD answers an unassigned or private data_type_code with CHANNEL_FAILURE, which is accepted here)
<exch_ext_data_chan_eof> ::= <Client:c_chan_ext_data> <Server:s_chan_failure>? <state_chan_eof>
# rfc4254 §5.1 a further session channel while a channel is open (state <state_chan_eof>)
<exch_chan_open_second_chan_eof> ::= <Client:c_chan_open_session> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_open_conf> <state_chan_eof> | <Server:s_chan_open_fail> <state_chan_eof> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward while a channel is open (state <state_chan_eof>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_chan_eof> ::= <Client:c_global_tcpip_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_eof> | <Server:s_request_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_tcpip_forward_any while a channel is open (state <state_chan_eof>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_forward_any_chan_eof> ::= <Client:c_global_tcpip_forward_any> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_eof> | <Server:s_request_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward while a channel is open (state <state_chan_eof>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_chan_eof> ::= <Client:c_global_cancel_forward> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_eof> | <Server:s_request_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §4/§7.1 global request c_global_cancel_forward_bad while a channel is open (state <state_chan_eof>): REQUEST_SUCCESS or REQUEST_FAILURE
<exch_global_cancel_bad_chan_eof> ::= <Client:c_global_cancel_forward_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_success> <state_chan_eof> | <Server:s_request_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §4 global request c_global_tcpip_forward_nr with want reply FALSE while a channel is open (state <state_chan_eof>): no response; followed by a request with a mandatory answer, see exch_global_forward_nr
<exch_global_forward_nr_chan_eof> ::= <Client:c_global_tcpip_forward_nr> <unsol_chan>* <exch_global_unknown_chan_eof>
# rfc4254 §4 global request c_global_cancel_forward_nr with want reply FALSE while a channel is open (state <state_chan_eof>): no response
<exch_global_cancel_nr_chan_eof> ::= <Client:c_global_cancel_forward_nr> <state_chan_eof>
# rfc4254 §4 global request c_global_unknown_noreply with want reply FALSE while a channel is open (state <state_chan_eof>): no response
<exch_global_unknown_noreply_chan_eof> ::= <Client:c_global_unknown_noreply> <state_chan_eof>
# rfc4252 §5.1 an authentication request of any method after SUCCESS while a channel is open (state <state_chan_eof>): silently ignored (silence) or FAILURE, never a second SUCCESS
<exch_ua_after_success_chan_eof> ::= <ua_req_after> <Server:s_ua_failure_np>? <state_chan_eof>
# rfc4254 §4 unknown global request while a channel is open (state <state_chan_eof>): REQUEST_FAILURE
<exch_global_unknown_chan_eof> ::= <Client:c_global_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_request_failure> <state_chan_eof> | <end_enc>)
# rfc4254 §4/§5 further requests, channels and global requests in state <state_chan_eof>
<chan_more_chan_eof> ::= <exch_env_chan_eof> | <exch_break_chan_eof> | <exch_unknown_chan_eof> | <exch_pty_chan_eof> | <exch_pty_nomodes_chan_eof> | <exch_x11_chan_eof> | <exch_x11_bad_cookie_chan_eof> | <exch_shell_chan_eof> | <exch_exec_chan_eof> | <exch_subsystem_chan_eof> | <exch_subsystem_bad_chan_eof> | <exch_break_nr_chan_eof> | <exch_env_nr_chan_eof> | <exch_unknown_nr_chan_eof> | <exch_pty_nr_chan_eof> | <exch_x11_nr_chan_eof> | <exch_shell_nr_chan_eof> | <exch_exec_nr_chan_eof> | <exch_subsystem_nr_chan_eof> | <exch_chan_open_direct_chan_eof> | <exch_chan_open_unknown_chan_eof> | <exch_ext_data_chan_eof> | <exch_chan_open_second_chan_eof> | <exch_global_forward_chan_eof> | <exch_global_forward_any_chan_eof> | <exch_global_cancel_chan_eof> | <exch_global_cancel_bad_chan_eof> | <exch_global_forward_nr_chan_eof> | <exch_global_cancel_nr_chan_eof> | <exch_global_unknown_noreply_chan_eof> | <exch_ua_after_success_chan_eof> | <exch_global_unknown_chan_eof>
# rfc4253 §11.4 unrecognized message type 128-191 in state <state_chan_eof>: UNIMPLEMENTED
<exch_unknown_type_reserved_chan_eof> ::= <Client:c_unknown_type_reserved> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_eof> | <end_enc>)
# rfc4253 §11.4 unrecognized message type 192-255 in state <state_chan_eof>: UNIMPLEMENTED
<exch_unknown_type_local_chan_eof> ::= <Client:c_unknown_type_local> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_eof> | <end_enc>)
# rfc4253 §11.4 unrecognized message type inside a layer range (9-19, 22-29, 35-49, 54-59, 62-79, 83-89, 101-127) in state <state_chan_eof>: UNIMPLEMENTED
<exch_unknown_type_gap_chan_eof> ::= <Client:c_unknown_type_gap> <Server:s_ignore>* (<Server:s_unimplemented> <state_chan_eof> | <end_enc>)
# rfc4254 §5.3 half-closed after EOF: channel stays open, the client sends no more data
<state_chan_eof> ::= <unsol_chan>* (<end_enc> | <chan_more_chan_eof> | <exch_window_adjust_eof> | <exch_window_overflow_eof> | <exch_winch_eof> | <exch_signal_eof> | <exch_xonxoff_eof> | <exch_close> | <exch_srv_close> | <exch_unknown_type_reserved_chan_eof> | <exch_unknown_type_local_chan_eof> | <exch_unknown_type_gap_chan_eof> | <newcompress_use> <state_chan_eof> | <exch_ignore> <state_chan_eof> | <exch_debug> <state_chan_eof> | <exch_unimplemented> <state_chan_eof> | <exch_ext_info_late> <state_chan_eof> | <newcompress_ok> <state_chan_eof> | <newcompress_abort> | <rekey_ok> <state_chan_eof> | <rekey_abort> | <exch_disconnect>)
# rfc4254 §6.2 pty-req: CHANNEL_SUCCESS or CHANNEL_FAILURE
<exch_pty> ::= <Client:c_creq_pty> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.2 pty-req without the terminal modes (C38): every reply is accepted
<exch_pty_nomodes> ::= <Client:c_creq_pty_nomodes> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.4 env
<exch_env> ::= <Client:c_creq_env> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.3.1 x11-req
<exch_x11> ::= <Client:c_creq_x11> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.3.1 x11-req with a cookie that is not hexadecimal (C85)
<exch_x11_bad_cookie> ::= <Client:c_creq_x11_bad_cookie> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.5 shell
<exch_shell> ::= <Client:c_creq_shell> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.5 exec
<exch_exec> ::= <Client:c_creq_exec> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.5 subsystem
<exch_subsystem> ::= <Client:c_creq_subsystem> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §6.5 subsystem name the server does not have: CHANNEL_FAILURE
<exch_subsystem_bad> ::= <Client:c_creq_subsystem_bad> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_failure> <state_chan> | <Server:s_chan_success> <state_chan_run> | <end_enc>)
# rfc4254 §6.2 pty-req with want reply FALSE: no response
<exch_pty_nr> ::= <Client:c_creq_pty_nr> <state_chan>
# rfc4254 §6.4 env with want reply FALSE
<exch_env_nr> ::= <Client:c_creq_env_nr> <state_chan>
# rfc4254 §6.3.1 x11-req with want reply FALSE
<exch_x11_nr> ::= <Client:c_creq_x11_nr> <state_chan>
# rfc4254 §6.5 shell with want reply FALSE
<exch_shell_nr> ::= <Client:c_creq_shell_nr> <state_chan_run>
# rfc4254 §6.5 exec with want reply FALSE
<exch_exec_nr> ::= <Client:c_creq_exec_nr> <state_chan_run>
# rfc4254 §6.5 subsystem with want reply FALSE
<exch_subsystem_nr> ::= <Client:c_creq_subsystem_nr> <state_chan_run>
# rfc4335 §3 break with want reply FALSE
<exch_break_nr> ::= <Client:c_creq_break_nr> <state_chan>
# rfc4254 §5.4 unknown request with want reply FALSE
<exch_creq_unknown_nr> ::= <Client:c_creq_unknown_nr> <state_chan>
# rfc4254 §6.7 window-change (no reply)
<exch_winch> ::= <Client:c_creq_winch> <state_chan>
# rfc4254 §6.8 xon-xoff (no reply)
<exch_xonxoff> ::= <Client:c_creq_xonxoff> <state_chan>
# rfc4254 §6.9 signal (no reply)
<exch_signal> ::= <Client:c_creq_signal> <state_chan>
# rfc4335 §3 break: CHANNEL_SUCCESS if a BREAK was performed, CHANNEL_FAILURE otherwise (C86-C88)
<exch_break> ::= <Client:c_creq_break> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan> | <Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §5.4 unknown request: CHANNEL_FAILURE
<exch_creq_unknown> ::= <Client:c_creq_unknown> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_failure> <state_chan> | <end_enc>)
# rfc4254 §5.2 CHANNEL_DATA
<exch_data> ::= <Client:c_chan_data> <state_chan>
# rfc4254 §5.2 WINDOW_ADJUST
<exch_window_adjust> ::= <Client:c_chan_window_adjust> <state_chan>
# rfc4254 §5.2 WINDOW_ADJUST that raises the window above 2^32-1 (C81): the spec defines no reaction, the connection may be closed
<exch_window_overflow> ::= <Client:c_chan_window_adjust_overflow> <state_chan>
# rfc4254 §5.2 WINDOW_ADJUST that raises the window above 2^32-1 (C81) while a program runs
<exch_window_overflow_run> ::= <Client:c_chan_window_adjust_overflow> <state_chan_run>
# rfc4254 §5.2 WINDOW_ADJUST that raises the window above 2^32-1 (C81) on a direct-tcpip channel
<exch_window_overflow_d> ::= <Client:c_chan_window_adjust_overflow> <state_chan_data>
# rfc4254 §5.2 WINDOW_ADJUST that raises the window above 2^32-1 (C81) after EOF
<exch_window_overflow_eof> ::= <Client:c_chan_window_adjust_overflow> <state_chan_eof>
# rfc4254 §5.2 data beyond the window or the maximum packet size (channel without a program): the spec makes no reaction mandatory
<exch_data_over> ::= <Client:c_chan_data_over> <state_chan>
# rfc4254 §5.2 data beyond the window or the maximum packet size (a program runs)
<exch_data_over_run> ::= <Client:c_chan_data_over> <state_chan_run>
# rfc4254 §5.2 data beyond the window or the maximum packet size (direct-tcpip channel)
<exch_data_over_d> ::= <Client:c_chan_data_over> <state_chan_data>
# rfc4254 §5.3 EOF: the channel stays open (every channel state)
<exch_eof> ::= <Client:c_chan_eof> <state_chan_eof>
# rfc4254 §6.7 window-change (no reply)
<exch_winch_run> ::= <Client:c_creq_winch> <state_chan_run>
# rfc4254 §6.9 signal (no reply)
<exch_signal_run> ::= <Client:c_creq_signal> <state_chan_run>
# rfc4335 §3 break
<exch_break_run> ::= <Client:c_creq_break> (<Server:s_ignore> | <Server:s_chan_open> <Client:c_chan_open_failure>)* (<Server:s_chan_success> <state_chan_run> | <Server:s_chan_failure> <state_chan_run> | <end_enc>)
# rfc4254 §5.2 CHANNEL_DATA to the program
<exch_data_run> ::= <Client:c_chan_data> <state_chan_run>
# rfc4254 §5.2 WINDOW_ADJUST
<exch_window_adjust_run> ::= <Client:c_chan_window_adjust> <state_chan_run>
# rfc4253 §6.1 a CHANNEL_DATA of up to 32000 bytes (channel without a program)
<exch_data_huge2> ::= <Client:c_chan_data_huge> <state_chan>
# rfc4253 §6.1 a CHANNEL_DATA of up to 32000 bytes
<exch_data_huge> ::= <Client:c_chan_data_huge> <state_chan_run>
# rfc4253 §6.1 / rfc4254 §5.2 a maximum-size CHANNEL_DATA
<exch_data_big> ::= <Client:c_chan_data_big> <state_chan_run>
# rfc4254 §5.2 CHANNEL_DATA
<exch_data_d> ::= <Client:c_chan_data> <state_chan_data>
# rfc4254 §5.2 WINDOW_ADJUST
<exch_window_adjust_d> ::= <Client:c_chan_window_adjust> <state_chan_data>
# rfc4254 §5.2 WINDOW_ADJUST after EOF
<exch_window_adjust_eof> ::= <Client:c_chan_window_adjust> <state_chan_eof>
# rfc4254 §6.7 window-change after EOF (the channel stays open, no reply)
<exch_winch_eof> ::= <Client:c_creq_winch> <state_chan_eof>
# rfc4254 §6.8 xon-xoff (no reply)
<exch_xonxoff_run> ::= <Client:c_creq_xonxoff> <state_chan_run>
# rfc4254 §6.8 xon-xoff on a direct-tcpip channel (no reply)
<exch_xonxoff_d> ::= <Client:c_creq_xonxoff> <state_chan_data>
# rfc4254 §6.8 xon-xoff after EOF (no reply)
<exch_xonxoff_eof> ::= <Client:c_creq_xonxoff> <state_chan_eof>
# rfc4254 §6.7 window-change on a direct-tcpip channel (no reply)
<exch_winch_d> ::= <Client:c_creq_winch> <state_chan_data>
# rfc4254 §6.9 signal on a direct-tcpip channel (no reply)
<exch_signal_d> ::= <Client:c_creq_signal> <state_chan_data>
# rfc4254 §6.9 signal after EOF (no reply)
<exch_signal_eof> ::= <Client:c_creq_signal> <state_chan_eof>
# rfc4254 §5.3 the client closes the channel: the server MUST answer with CLOSE (number reusable afterwards)
<exch_close> ::= <Client:c_chan_close> <unsol_chan>* <Server:s_chan_close> <state_conn>
# rfc4254 §5.3 the server closes the channel: the client answers with CLOSE
<exch_srv_close> ::= <Server:s_chan_close> <Client:c_chan_close> <state_conn>
# ======== omissions (each: spec section, nearest nonterminal, reason) ========
# TODO: rfc4462 §2-§5 GSS-API key exchange, gssapi-with-mic token exchange, gssapi-keyex with a valid MIC (nearest <kex_state>, <exch_ua_gssapi>): needs a Kerberos/GSS mechanism and a KDC, a third party the test setup cannot provide. The requests that need no GSS context (<c_ua_gssapi_keyex>, <c_ua_gssapi_nonutf8_user>, the unsupported-OID request) are sent.
# rfc8308 §3.2 delay-compression: the client offers it (<ext_c_val_dc>, <ext_c_val_dc_bad> as a breaker); the observer records the lists of both EXT_INFO messages (SshState.dc), switches the server stream at USERAUTH_SUCCESS and the client stream at the client's NEWCOMPRESS when both sent the extension (<newcompress_use>); without the extension the server answers NEWCOMPRESS with UNIMPLEMENTED (<newcompress_ok>, <newcompress_abort>). No tested server sends the extension, so the use is not reached live (tools/dctest.py checks the observer offline).
# TODO: rfc4344 §4 / rfc4253 §6.3 the ciphers twofish*-cbc/-ctr, serpent*-cbc/-ctr and the 'arcfour' stream ciphers (nearest <enc_na_name>): the cryptography library of the test images (cryptography 51) has no Twofish and no Serpent, and their text (the algorithm definitions, which RFC 4253 §6.3 only names) is not in refs/spec; arcfour is offered as the breaker <enc_arcfour_c> (rfc8758: MUST NOT be negotiated) and never used. AES-CTR/-CBC, 3DES, Blowfish, CAST-128 and IDEA in CBC/CTR mode, the cipher 'none' and the MACs hmac-sha1, hmac-sha1-96, hmac-md5, hmac-md5-96, hmac-sha2-256 and hmac-sha2-512 ARE negotiated and used (<enc_list_ctr_c>, <mac_list_ctr_c>): the observer decrypts the packet_length on arrival (SshState._step_ctr) and the packet is then framed by it.

# ======== constraints the grammar rules cannot express ========
where forall <x> in <pname_list>: namelist_ok(<x>)
where forall <x> in <pname_list>: from_u32(bytes(<x>)[:4]) == len(bytes(<x>)) - 4
where forall <x> in <user_valid>: <x>.<len> == u32(len(bytes(<x>.<user_valid_text>)))
where forall <x> in <user_bad>: <x>.<len> == u32(len(bytes(<x>.<user_bad_text>)))
where forall <x> in <password_valid>: <x>.<len> == u32(len(bytes(<x>.<password_valid_text>)))
where forall <x> in <password_bad>: <x>.<len> == u32(len(bytes(<x>.<password_bad_text>)))
where forall <x> in <exec_cmd>: <x>.<len> == u32(len(bytes(<x>.<exec_cmd_text>)))
where forall <x> in <subsystem_name>: <x>.<len> == u32(len(bytes(<x>.<subsystem_text>)))
where forall <x> in <s_kexinit>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_kexinit>)
where forall <x> in <s_kexinit_t>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_kexinit_t>)
where forall <x> in <s_kexinit_t>: server_indicator_ok(<x>)
where forall <x> in <s_kexinit_t>: kexinit_lists_ok(<x>)
where forall <x> in <s_guess_pkt>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_guess_pkt>)
where forall <x> in <s_kexinit>: server_indicator_ok(<x>)
where forall <x> in <s_kexinit>: kexinit_lists_ok(<x>)
where forall <x> in <kex_list_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_any>)))
where forall <x> in <hk_list_c>: <x>.<len> == u32(len(bytes(<x>.<hk_list_body>)))
where forall <x> in <enc_list_c>: <x>.<len> == u32(len(bytes(<x>.<enc_list_body>)))
where forall <x> in <enc_list128_c>: <x>.<len> == u32(len(bytes(<x>.<enc_list128_body>)))
where forall <x> in <enc_list256_c>: <x>.<len> == u32(len(bytes(<x>.<enc_list256_body>)))
where forall <x> in <mac_list_c>: <x>.<len> == u32(len(bytes(<x>.<mac_list_body>)))
where forall <x> in <mac_list128_c>: <x>.<len> == u32(len(bytes(<x>.<mac_list128_body>)))
where forall <x> in <mac_list256_c>: <x>.<len> == u32(len(bytes(<x>.<mac_list256_body>)))
where forall <x> in <enc_list_ctr_c>: <x>.<len> == u32(len(bytes(<x>.<enc_list_ctr_body>)))
where forall <x> in <mac_list_ctr_c>: <x>.<len> == u32(len(bytes(<x>.<mac_list_ctr_body>)))
where forall <x> in <comp_list_c>: <x>.<len> == u32(len(bytes(<x>.<comp_body>)))
where forall <x> in <comp_list_none>: <x>.<len> == u32(len(bytes(<x>.<comp_none>)))
where forall <x> in <c_kexinit>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit>)), 8, 4)
where forall <x> in <s_disconnect_plain>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<pp_s_disconnect>)
where forall <x> in <pp_s_disconnect>: fields_ok(<x>, 'RUL')
where forall <x> in <qc_string_comp>: <x>.<len> == u32(len(bytes(<x>.<qc_bytes_comp>)))
where forall <x> in <qc_string>: <x>.<len> == u32(len(bytes(<x>.<qc_bytes>)))
where forall <x> in <c_ecdh_init>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init>)), 8, 4)
where forall <x> in <c_ecdh_init_comp>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init_comp>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init_comp>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init_comp>)), 8, 4)
where forall <x> in <kb_hostkey_str>: <x>.<plen> == u32(len(bytes(<x>.<kb_body>)))
where forall <x> in <sig_ecdsa_blob>: <x>.<plen> == u32(len(bytes(<x>.<sig_ecdsa_rs>)))
where forall <x> in <sig_str>: <x>.<plen> == u32(len(bytes(<x>.<sig_body>)))
where forall <x> in <s_ecdh_reply>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_ecdh_reply>)
where forall <x> in <s_ecdh_reply>: kex_reply_ok(<x>)
where forall <x> in <kex_list_dh_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_dh>)))
where forall <x> in <c_kexinit_dh>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_dh>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_dh>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_dh>)), 8, 4)
where forall <x> in <dh_e_string>: <x>.<len> == u32(len(bytes(<x>.<dh_e_bytes>)))
where forall <x> in <c_dh_init>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init>)), 8, 4)
where forall <x> in <s_dh_reply>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_dh_reply>)
where forall <x> in <s_dh_reply>: kex_reply_ok(<x>)
where forall <x> in <s_dh_reply>: dh_f_ok(<x>)
where forall <x> in <s_dh_reply_f_zero>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_dh_reply_f_zero>)  # [PFB-SSH-T1] see README.md
where forall <x> in <s_dh_reply_f_zero>: tolerated("dh_f_zero")  # [PFB-SSH-T1] see README.md
where forall <x> in <kex_list_gex_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_gex>)))
where forall <x> in <c_kexinit_gex>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_gex>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_gex>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_gex>)), 8, 4)
where forall <x> in <c_gex_request>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_request>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_request>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_request>)), 8, 4)
where forall <x> in <c_gex_request_old>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_request_old>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_request_old>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_request_old>)), 8, 4)
where forall <x> in <s_gex_group>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_gex_group>)
where forall <x> in <s_gex_group>: gex_group_ok(<x>)
where forall <x> in <gex_e_string>: <x>.<len> == u32(len(bytes(<x>.<gex_e_bytes>)))
where forall <x> in <c_gex_init>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_init>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_init>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_init>)), 8, 4)
where forall <x> in <s_gex_reply>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_gex_reply>)
where forall <x> in <s_gex_reply>: kex_reply_ok(<x>)
where forall <x> in <s_gex_reply>: dh_f_ok(<x>)
where forall <x> in <c_newkeys>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_newkeys>)) + int_of(<x>.<padlen>))
where forall <x> in <c_newkeys>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_newkeys>)), 8, 4)
where forall <x> in <s_newkeys>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_newkeys>)
where forall <x> in <ua_nl>: <x>.<len> == u32(len(bytes(<x>.<ua_nl_body>)))
where forall <x> in <creq_name_rx>: <x>.<len> == u32(len(bytes(<x>.<creq_name_rx_body>)))
where forall <x> in <p_s_ext_info>: fields_ok(<x>, 'E')
where forall <x> in <ext_c_name_unknown>: <x>.<len> == u32(len(bytes(<x>.<ext_c_name_unknown_text>)))
where forall <x> in <ext_c_val_any>: <x>.<len> == u32(len(bytes(<x>.<ext_c_val_any_text>)))
where forall <x> in <ignore_data>: <x>.<len> == u32(len(bytes(<x>.<ign_data_tx>)))
where forall <x> in <p_s_ignore>: fields_ok(<x>, 'S')
where forall <x> in <debug_msg>: <x>.<len> == u32(len(bytes(<x>.<debug_msg_text>)))
where forall <x> in <p_s_debug>: fields_ok(<x>, 'BUL')
where forall <x> in <p_s_unimplemented>: fields_ok(<x>, 'I')
where forall <x> in <p_s_disconnect>: fields_ok(<x>, 'RUL')
where forall <x> in <disc_descr>: <x>.<len> == u32(len(bytes(<x>.<disc_descr_text>)))
where forall <x> in <c_disconnect_plain>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_disconnect_plain>)) + int_of(<x>.<padlen>))
where forall <x> in <c_disconnect_plain>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_disconnect_plain>)), 8, 4)
where forall <x> in <svc_unknown>: <x>.<len> == u32(len(bytes(<x>.<svc_unknown_text>)))
where forall <x> in <p_s_service_accept>: fields_ok(<x>, 'S')
where forall <x> in <meth_unknown>: <x>.<len> == u32(len(bytes(<x>.<meth_unknown_text>)))
where forall <x> in <submethods_hint>: <x>.<len> == u32(len(bytes(<x>.<submethods_text>)))
where forall <x> in <p_s_ua_failure>: fields_ok(<x>, 'MF')
where forall <x> in <p_s_ua_success>: fields_ok(<x>, 'D')
where forall <x> in <p_s_ua_banner>: fields_ok(<x>, 'UL')
where forall <x> in <p_s_ua_pk_ok>: fields_ok(<x>, 'T')
where forall <x> in <p_s_ua_passwd_changereq>: fields_ok(<x>, 'UL')
where forall <x> in <p_s_ua_info_request>: fields_ok(<x>, 'UULP')
where forall <x> in <grq_unknown>: <x>.<len> == u32(len(bytes(<x>.<grq_unknown_text>)))
where forall <x> in <bind_addr>: <x>.<len> == u32(len(bytes(<x>.<bind_addr_text_ne>)))
where forall <x> in <p_s_global_request_wr>: fields_ok(<x>, 'Gp*')
where forall <x> in <p_s_global_request_nr>: fields_ok(<x>, 'Gb*')
where forall <x> in <chan_recip>: <x> == chan_remote_of(<x>)
where forall <x> in <ct_unknown>: <x>.<len> == u32(len(bytes(<x>.<ct_unknown_text>)))
where forall <x> in <dt_host>: <x>.<len> == u32(len(bytes(<x>.<dt_host_text>)))
where forall <x> in <p_s_chan_open_conf>: fields_ok(<x>, 'CIII*')
where forall <x> in <p_s_chan_open_fail>: fields_ok(<x>, 'CIUL')
where forall <x> in <p_s_chan_open_fail_unknown>: fields_ok(<x>, 'C3UL')
where forall <x> in <p_ch_open_fwd>: fields_ok(<x>, 'SIIISISI')
where forall <x> in <p_ch_open_x11>: fields_ok(<x>, 'SIIISI')
where forall <x> in <p_ch_open_other>: fields_ok(<x>, 'yIII*')
where forall <x> in <p_s_chan_open_conf>: open_conf_ok(<x>)
where forall <x> in <data_text>: <x> == chan_data_text_of(<x>)
where forall <x> in <data_str>: <x>.<len> == u32(len(bytes(<x>.<data_text>)))
where forall <x> in <data_big_text>: <x> == big_text_of(<x>)
where forall <x> in <data_big>: <x>.<len> == u32(len(bytes(<x>.<data_big_text>)))
where forall <x> in <data_huge_text>: <x> == huge_text_of(<x>)
where forall <x> in <data_huge>: <x>.<len> == u32(len(bytes(<x>.<data_huge_text>)))
where forall <x> in <data_over_text>: <x> == over_text_of(<x>)
where forall <x> in <data_over>: <x>.<len> == u32(len(bytes(<x>.<data_over_text>)))
where forall <x> in <p_s_chan_data>: fields_ok(<x>, 'CS')
where forall <x> in <p_s_chan_ext_data>: fields_ok(<x>, 'CIS')
where forall <x> in <window_add>: window_add_ok(<x>)
where forall <x> in <p_s_chan_window_adjust>: fields_ok(<x>, 'CJ')
where forall <x> in <p_s_chan_eof>: fields_ok(<x>, 'C')
where forall <x> in <p_s_chan_close>: fields_ok(<x>, 'C')
where forall <x> in <p_s_chan_success>: fields_ok(<x>, 'C')
where forall <x> in <p_s_chan_failure>: fields_ok(<x>, 'C')
where forall <x> in <req_unknown>: <x>.<len> == u32(len(bytes(<x>.<req_unknown_text>)))
where forall <x> in <term_str>: <x>.<len> == u32(len(bytes(<x>.<term_text>)))
where forall <x> in <tty_modes>: <x>.<len> == u32(len(bytes(<x>.<tty_modes_list>)))
where forall <x> in <env_name>: <x>.<len> == u32(len(bytes(<x>.<env_name_text>)))
where forall <x> in <env_val_ne>: <x>.<len> == u32(len(bytes(<x>.<env_val_text>)))
where forall <x> in <sig_ext>: <x>.<len> == u32(len(bytes(<x>.<sig_ext_text>)))
where forall <x> in <x11_proto>: <x>.<len> == u32(len(bytes(<x>.<x11_proto_text>)))
where forall <x> in <x11_cookie>: <x>.<len> == u32(len(bytes(<x>.<x11_cookie_text>)))
where forall <x> in <p_s_creq_exit_status>: fields_ok(<x>, 'CXbI')
where forall <x> in <p_s_creq_exit_signal>: fields_ok(<x>, 'CZbSBUL')
where forall <x> in <p_s_creq_xonxoff>: fields_ok(<x>, 'CxbB')
where forall <x> in <p_s_creq_other_nr>: fields_ok(<x>, 'CYb*')
where forall <x> in <p_s_creq_other_wr>: fields_ok(<x>, 'CYp*')
where forall <x> in <kbd_resp_list>: kbd_list_ok(<x>, 0, True)
where forall <x> in <kbd_resp_list_bad>: kbd_list_ok(<x>, 0, False)
where forall <x> in <kbd_resp_list_count>: kbd_list_ok(<x>, 1, True)
where forall <x> in <p_s_ua_failure_np>: fields_ok(<x>, 'Mb')
where forall <x> in <ignore_bad_pad>: <x>.<len> == u32(len(bytes(<x>.<ign_bad_pad_data>)))
where forall <x> in <c_plain_bad_pad>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ignore_plain_bad_pad>)) + int_of(<x>.<padlen>))
where forall <x> in <c_plain_bad_pad>: <x>.<padlen> == padlen_lt4(len(bytes(<x>.<p_c_ignore_plain_bad_pad>)))
where forall <x> in <c_plain_bad_align>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ignore_plain>)) + int_of(<x>.<padlen>))
where forall <x> in <c_plain_bad_align>: <x>.<padlen> == padlen_misaligned(len(bytes(<x>.<p_c_ignore_plain>)))
where forall <x> in <c_plain_bad_mac>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ignore_plain>)) + int_of(<x>.<padlen>))
where forall <x> in <c_plain_bad_mac>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ignore_plain>)), 8, 4)
where forall <x> in <c_plain_compressed>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_plain_compressed>)) + int_of(<x>.<padlen>))
where forall <x> in <c_plain_compressed>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_plain_compressed>)), 8, 4)
where forall <x> in <s_ignore_plain>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<pp_s_ignore>)
where forall <x> in <s_debug_plain>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<pp_s_debug>)
where forall <x> in <s_unimplemented_plain>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<pp_s_unimplemented>)
where forall <x> in <c_ignore_plain>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ignore_plain>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ignore_plain>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ignore_plain>)), 8, 4)
where forall <x> in <c_debug_plain>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_debug_plain>)) + int_of(<x>.<padlen>))
where forall <x> in <c_debug_plain>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_debug_plain>)), 8, 4)
where forall <x> in <c_unknown_type_kex>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_unknown_kex>)) + int_of(<x>.<padlen>))
where forall <x> in <c_unknown_type_kex>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_unknown_kex>)), 8, 4)
where forall <x> in <ignore_bad_enc>: <x>.<len> == u32(len(bytes(<x>.<ign_bad_enc_data>)))
where forall <x> in <user_nonutf8>: <x>.<len> == u32(len(bytes(<x>.<user_nonutf8_text>)))
where forall <x> in <password_nonutf8>: <x>.<len> == u32(len(bytes(<x>.<password_nonutf8_text>)))
where forall <x> in <mic_string>: <x>.<len> == u32(len(bytes(<x>.<mic_text>)))
where forall <x> in <x11_cookie_bad>: <x>.<len> == u32(len(bytes(<x>.<x11_cookie_bad_text>)))
where forall <x> in <subsystem_bad>: <x>.<len> == u32(len(bytes(<x>.<subsystem_bad_text>)))
where forall <x> in <bind_addr6>: <x>.<len> == u32(len(bytes(<x>.<bind_addr_text_ne6>)))
where forall <x> in <fwd_addr>: <x>.<len> == u32(len(bytes(<x>.<fwd_addr_text>)))
where forall <x> in <kex_list_re_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_re>)))
where forall <x> in <kex_list_dh_re_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_dh_re>)))
where forall <x> in <p_s_rekey_kexinit>: fields_ok(<x>, 'K')
where forall <x> in <p_s_rekey_kexinit_t>: fields_ok(<x>, 'k')
where forall <x> in <p_s_rekey_ecdh_reply>: fields_ok(<x>, 'Q')
where forall <x> in <p_s_rekey_dh_reply>: fields_ok(<x>, 'Q')
where forall <x> in <kex_list_gex_re_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_gex_re>)))
where forall <x> in <p_s_rekey_gex_group>: fields_ok(<x>, 'g')
where forall <x> in <p_s_rekey_gex_reply>: fields_ok(<x>, 'Q')
where forall <x> in <kex_list_guess_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_guess>)))
where forall <x> in <kexl_bad_empty_name>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_empty_name_body>)))
where forall <x> in <kexl_bad_space>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_space_body>)))
where forall <x> in <kexl_bad_nonascii>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_nonascii_body>)))
where forall <x> in <kexl_bad_nul>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_nul_body>)))
where forall <x> in <kexl_bad_ctl>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_ctl_body>)))
where forall <x> in <kexl_bad_del>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_del_body>)))
where forall <x> in <kexl_bad_long>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_long_body>)))
where forall <x> in <kexl_bad_two_at>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_two_at_body>)))
where forall <x> in <kexl_bad_bad_domain>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_bad_domain_body>)))
where forall <x> in <kexl_bad_ext_info_s>: <x>.<len> == u32(len(bytes(<x>.<kexl_bad_ext_info_s_body>)))
where forall <x> in <enc_arcfour_c>: <x>.<len> == u32(len(bytes(<x>.<enc_arcfour_body>)))
where forall <x> in <qc_bad_len>: <x>.<len> == u32(len(bytes(<x>.<qc_bad_len_bytes>)))
where forall <x> in <c_ecdh_init_bad_len>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init_bad_len>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init_bad_len>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init_bad_len>)), 8, 4)
where forall <x> in <qc_bad_off_curve>: <x>.<len> == u32(len(bytes(<x>.<qc_bad_off_curve_bytes>)))
where forall <x> in <c_ecdh_init_bad_off_curve>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init_bad_off_curve>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init_bad_off_curve>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init_bad_off_curve>)), 8, 4)
where forall <x> in <qc_bad_low_order>: <x>.<len> == u32(len(bytes(<x>.<qc_bad_low_order_bytes>)))
where forall <x> in <c_ecdh_init_bad_low_order>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init_bad_low_order>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init_bad_low_order>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init_bad_low_order>)), 8, 4)
where forall <x> in <ecdh_close_lax>: lax_abort_ok(<x>)
where forall <x> in <c_dh_init_bad_zero>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_zero>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_zero>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_zero>)), 8, 4)
where forall <x> in <c_dh_init_bad_one>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_one>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_one>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_one>)), 8, 4)
where forall <x> in <dh_e_string_bad_pm1>: <x>.<len> == u32(len(bytes(<x>.<dh_e_bad_pm1_bytes>)))
where forall <x> in <c_dh_init_bad_pm1>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_pm1>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_pm1>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_pm1>)), 8, 4)
where forall <x> in <dh_e_string_bad_ge_p>: <x>.<len> == u32(len(bytes(<x>.<dh_e_bad_ge_p_bytes>)))
where forall <x> in <c_dh_init_bad_ge_p>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_ge_p>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_ge_p>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_ge_p>)), 8, 4)
where forall <x> in <c_dh_init_bad_zero_nonmin>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_zero_nonmin>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_zero_nonmin>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_zero_nonmin>)), 8, 4)
where forall <x> in <dh_e_string_bad_extra_zero>: <x>.<len> == u32(len(bytes(<x>.<dh_e_bad_extra_zero_bytes>)))
where forall <x> in <c_dh_init_bad_extra_zero>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_extra_zero>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_extra_zero>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_extra_zero>)), 8, 4)
where forall <x> in <dh_e_string_bad_msb_set>: <x>.<len> == u32(len(bytes(<x>.<dh_e_bad_msb_set_bytes>)))
where forall <x> in <c_dh_init_bad_msb_set>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_dh_init_bad_msb_set>)) + int_of(<x>.<padlen>))
where forall <x> in <c_dh_init_bad_msb_set>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_dh_init_bad_msb_set>)), 8, 4)
where forall <x> in <c_plain_bad_layer>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_plain_bad_layer>)) + int_of(<x>.<padlen>))
where forall <x> in <c_plain_bad_layer>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_plain_bad_layer>)), 8, 4)
where forall <x> in <c_gex_init_bad_zero>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_init_bad_zero>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_init_bad_zero>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_init_bad_zero>)), 8, 4)
where forall <x> in <gex_e_string_bad_one_less>: <x>.<len> == u32(len(bytes(<x>.<gex_e_bad_one_less_bytes>)))
where forall <x> in <c_gex_init_bad_one_less>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_init_bad_one_less>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_init_bad_one_less>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_init_bad_one_less>)), 8, 4)
where forall <x> in <gex_e_string_bad_pm1>: <x>.<len> == u32(len(bytes(<x>.<gex_e_bad_pm1_bytes>)))
where forall <x> in <c_gex_init_bad_pm1>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_init_bad_pm1>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_init_bad_pm1>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_init_bad_pm1>)), 8, 4)
where forall <x> in <gex_e_string_bad_ge_p>: <x>.<len> == u32(len(bytes(<x>.<gex_e_bad_ge_p_bytes>)))
where forall <x> in <c_gex_init_bad_ge_p>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_gex_init_bad_ge_p>)) + int_of(<x>.<padlen>))
where forall <x> in <c_gex_init_bad_ge_p>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_gex_init_bad_ge_p>)), 8, 4)
where forall <x> in <kex_list_right_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_right>)))
where forall <x> in <hk_list_right_c>: <x>.<len> == u32(len(bytes(<x>.<hk_list_body_right>)))
where forall <x> in <c_kexinit_guess_wrong>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_guess_wrong>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_guess_wrong>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_guess_wrong>)), 8, 4)
where forall <x> in <c_kexinit_guess_right>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_guess_right>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_guess_right>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_guess_right>)), 8, 4)
where forall <x> in <c_kexinit_true_noguess>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_guess_wrong>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_true_noguess>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_guess_wrong>)), 8, 4)
where forall <x> in <c_ecdh_init_guess>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecdh_init>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecdh_init_guess>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecdh_init>)), 8, 4)
where forall <x> in <c_kexinit_second>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_second>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit>)), 8, 4)
where forall <x> in <kex_list_xinfo_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_xinfo>)))
where forall <x> in <c_kexinit_xinfo>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_xinfo>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_xinfo>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_xinfo>)), 8, 4)
where forall <x> in <kex_list_ecmqv_c>: <x>.<len> == u32(len(bytes(<x>.<kex_list_body_guess>)))
where forall <x> in <c_kexinit_ecmqv>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_kexinit_ecmqv>)) + int_of(<x>.<padlen>))
where forall <x> in <c_kexinit_ecmqv>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_kexinit_ecmqv>)), 8, 4)
where forall <x> in <qc_string_ecmqv>: <x>.<len> == u32(len(bytes(<x>.<qc_bytes_ecmqv>)))
where forall <x> in <c_ecmqv_init>: <x>.<pkt_len> == u32(1 + len(bytes(<x>.<p_c_ecmqv_init>)) + int_of(<x>.<padlen>))
where forall <x> in <c_ecmqv_init>: <x>.<padlen> == padlen_for(len(bytes(<x>.<p_c_ecmqv_init>)), 8, 4)
where forall <x> in <s_ecmqv_reply>: packet_ok(<x>.<pkt_len>, <x>.<padlen>, <x>.<p_s_ecmqv_reply>)
where forall <x> in <s_ecmqv_reply>: ecmqv_reply_ok(<x>)
where forall <x> in <p_s_ua_gssapi_response>: fields_ok(<x>, 'S')
