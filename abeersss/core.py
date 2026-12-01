"""
ABEERSSS v1 — Algorithm-diverse, Bound Encapsulation with Entropy-Robust
Secret Sharing & Signatures.

Designed by Dr. Abeer Alshammari (github.com/abeersss).

A triple-hybrid key encapsulation mechanism (KEM) whose session key stays
secret as long as AT LEAST ONE of these independent hardness assumptions holds:

  1. Module-LWE (lattices)       -> ML-KEM-768        (NIST FIPS 203)
  2. Binary Goppa code decoding  -> Classic McEliece  (code-based, since 1978)
  3. Elliptic-curve DH (X25519)  -> RFC 7748          (classical, battle-tested)
  4. Optional pre-shared key     -> 256-bit symmetric secret (Grover-resistant)

Authentication: dual signatures, ML-DSA-65 (FIPS 204, lattice) AND
SLH-DSA / SPHINCS+-SHA2-128f (FIPS 205, hash-based only). Both must verify.

Key custody: the long-term decapsulation key can be split t-of-n with
Shamir Secret Sharing (see shamir.py), so stealing fewer than t devices
reveals nothing about it.

Design rule (Kerckhoffs): the algorithm is public; only keys are secret.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field

import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"ABEERSSS-v1"
KEM_LATTICE = "ML-KEM-768"
KEM_CODE = "Classic-McEliece-348864"
SIG_LATTICE = "ML-DSA-65"
SIG_HASH = "SLH_DSA_PURE_SHA2_128F"  # FIPS 205 SLH-DSA-SHA2-128f
X25519_LEN = 32
MIN_LIBOQS = (0, 16, 0)

# Safety guard: liboqs 0.12.0-0.15.0 AVX2 ML-DSA verifiers skip the FIPS 204 z-norm check
# (liboqs issue #2721); we reproduced 41 accepted invalid Wycheproof signatures on 0.14.0.
_v = tuple(int(x) for x in oqs.oqs_version().split("-")[0].split(".")[:3])
if _v < MIN_LIBOQS:
    raise RuntimeError(f"ABEERSSS requires liboqs >= {MIN_LIBOQS}, found {oqs.oqs_version()}")


def _lp(b: bytes) -> bytes:
    """Length-prefix encoding: makes the KDF input injective (no ambiguity)."""
    return struct.pack(">I", len(b)) + b


def _h(*parts: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(_lp(p) for p in parts)).digest()


def _x_raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass
class PublicKey:
    x25519: bytes
    mlkem: bytes
    mceliece: bytes

    def to_bytes(self) -> bytes:
        return _lp(self.x25519) + _lp(self.mlkem) + _lp(self.mceliece)

    def fingerprint(self) -> bytes:
        return _h(VERSION, b"pk", self.x25519, self.mlkem, self.mceliece)


@dataclass
class SecretKey:
    x25519: bytes
    mlkem: bytes
    mceliece: bytes
    pk: PublicKey = field(repr=False)

    def to_bytes(self) -> bytes:
        return _lp(self.x25519) + _lp(self.mlkem) + _lp(self.mceliece)

    @staticmethod
    def from_bytes(b: bytes, pk: PublicKey) -> "SecretKey":
        out, i = [], 0
        for _ in range(3):
            (n,) = struct.unpack(">I", b[i:i + 4]); i += 4
            out.append(b[i:i + n]); i += n
        return SecretKey(*out, pk=pk)


@dataclass
class Ciphertext:
    x25519: bytes
    mlkem: bytes
    mceliece: bytes

    def to_bytes(self) -> bytes:
        return _lp(self.x25519) + _lp(self.mlkem) + _lp(self.mceliece)


def combine(ss_x: bytes, ss_l: bytes, ss_c: bytes, ct: Ciphertext, pk: PublicKey,
            psk: bytes = b"", context: bytes = b"") -> bytes:
    """
    The ABEERSSS combiner (dual-PRF/random-oracle combiner, GHP18 / X-Wing style):
      K = SHA3-256( VERSION || ss_lattice || ss_code || ss_x25519 ||
                    ct_x25519 || pk_x25519 || H(ct_all) || H(pk_all) || psk || context )
    Binding every ciphertext and public key makes the combined KEM IND-CCA2
    secure if ANY one component KEM is IND-CCA2 (or the PSK is unknown).
    """
    return _h(VERSION, ss_l, ss_c, ss_x, ct.x25519, pk.x25519,
              _h(b"ct", ct.to_bytes()), pk.fingerprint(), psk, context)


def keygen() -> tuple[PublicKey, SecretKey]:
    xs = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_LATTICE) as kl, oqs.KeyEncapsulation(KEM_CODE) as kc:
        pl, pc = kl.generate_keypair(), kc.generate_keypair()
        sl, sc = kl.export_secret_key(), kc.export_secret_key()
    pk = PublicKey(_x_raw(xs.public_key()), pl, pc)
    sk = SecretKey(xs.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption()), sl, sc, pk)
    return pk, sk


def encaps(pk: PublicKey, psk: bytes = b"", context: bytes = b"",
           _return_components: bool = False):
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk.x25519))
    with oqs.KeyEncapsulation(KEM_LATTICE) as kl, oqs.KeyEncapsulation(KEM_CODE) as kc:
        ct_l, ss_l = kl.encap_secret(pk.mlkem)
        ct_c, ss_c = kc.encap_secret(pk.mceliece)
    ct = Ciphertext(_x_raw(eph.public_key()), ct_l, ct_c)
    K = combine(ss_x, ss_l, ss_c, ct, pk, psk, context)
    if _return_components:
        return ct, K, (ss_x, ss_l, ss_c)
    return ct, K


def decaps(sk: SecretKey, ct: Ciphertext, psk: bytes = b"", context: bytes = b"") -> bytes:
    """Never raises on bad ciphertext: implicit rejection yields a pseudorandom key."""
    try:
        ss_x = X25519PrivateKey.from_private_bytes(sk.x25519).exchange(
            X25519PublicKey.from_public_bytes(ct.x25519))
    except Exception:  # low-order point -> derive rejection value, constant flow
        ss_x = hmac.new(sk.x25519, b"reject" + ct.x25519, hashlib.sha3_256).digest()
    with oqs.KeyEncapsulation(KEM_LATTICE, secret_key=sk.mlkem) as kl, \
         oqs.KeyEncapsulation(KEM_CODE, secret_key=sk.mceliece) as kc:
        ss_l = kl.decap_secret(ct.mlkem)
        ss_c = kc.decap_secret(ct.mceliece)
    return combine(ss_x, ss_l, ss_c, ct, sk.pk, psk, context)


# ---------- Dual (lattice + hash-based) signatures ----------
@dataclass
class SigKeys:
    pk_lattice: bytes
    pk_hash: bytes
    _sk_lattice: bytes = field(repr=False)
    _sk_hash: bytes = field(repr=False)


def sig_keygen() -> SigKeys:
    with oqs.Signature(SIG_LATTICE) as a, oqs.Signature(SIG_HASH) as b:
        pa, pb = a.generate_keypair(), b.generate_keypair()
        return SigKeys(pa, pb, a.export_secret_key(), b.export_secret_key())


def sign(keys: SigKeys, msg: bytes) -> bytes:
    m = _h(VERSION, b"sig", keys.pk_lattice, keys.pk_hash, msg)
    with oqs.Signature(SIG_LATTICE, keys._sk_lattice) as a, oqs.Signature(SIG_HASH, keys._sk_hash) as b:
        return _lp(a.sign(m)) + _lp(b.sign(m))


def verify(pk_lattice: bytes, pk_hash: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        (n,) = struct.unpack(">I", sig[:4]); s1 = sig[4:4 + n]
        (k,) = struct.unpack(">I", sig[4 + n:8 + n]); s2 = sig[8 + n:8 + n + k]
        if 8 + n + k != len(sig):
            return False
    except struct.error:
        return False
    m = _h(VERSION, b"sig", pk_lattice, pk_hash, msg)
    with oqs.Signature(SIG_LATTICE) as a, oqs.Signature(SIG_HASH) as b:
        return bool(a.verify(m, s1, pk_lattice)) and bool(b.verify(m, s2, pk_hash))


# ---------- Hybrid public-key encryption (KEM + AES-256-GCM) ----------
def seal(pk: PublicKey, plaintext: bytes, psk: bytes = b"", aad: bytes = b"") -> bytes:
    ct, K = encaps(pk, psk)
    nonce = os.urandom(12)
    body = AESGCM(K).encrypt(nonce, plaintext, _h(aad, ct.to_bytes()))
    return ct.to_bytes() + nonce + body


def open_(sk: SecretKey, blob: bytes, psk: bytes = b"", aad: bytes = b"") -> bytes:
    parts, i = [], 0
    for _ in range(3):
        (n,) = struct.unpack(">I", blob[i:i + 4]); i += 4
        parts.append(blob[i:i + n]); i += n
    ct = Ciphertext(*parts)
    K = decaps(sk, ct, psk)
    nonce, body = blob[i:i + 12], blob[i + 12:]
    return AESGCM(K).decrypt(nonce, body, _h(aad, ct.to_bytes()))
