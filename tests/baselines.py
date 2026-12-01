"""Baseline comparison: X25519, ML-KEM-768, X-Wing-style 2-way hybrid, ABEERSSS.
Reports medians with 95% bootstrap confidence intervals. Writes results/baselines.json."""
import json, os, statistics, sys, time, warnings
import numpy as np

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import oqs  # noqa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa
from cryptography.hazmat.primitives import serialization  # noqa
from abeersss import core  # noqa

rng = np.random.default_rng(7)
raw = lambda p: p.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def timeit(f, n):
    out = []
    for _ in range(n):
        t0 = time.perf_counter_ns(); f(); out.append((time.perf_counter_ns() - t0) / 1e6)
    a = np.array(out)
    boots = np.median(rng.choice(a, (2000, len(a))), axis=1)
    return {"median_ms": round(float(np.median(a)), 4),
            "ci95_ms": [round(float(np.percentile(boots, 2.5)), 4), round(float(np.percentile(boots, 97.5)), 4)]}


def x25519_scheme():
    sk = X25519PrivateKey.generate(); pk = raw(sk.public_key())
    def enc():
        e = X25519PrivateKey.generate(); return raw(e.public_key()), e.exchange(X25519PublicKey.from_public_bytes(pk))
    ct, _ = enc()
    dec = lambda: sk.exchange(X25519PublicKey.from_public_bytes(ct))
    kg = lambda: raw(X25519PrivateKey.generate().public_key())
    return kg, enc, dec, len(pk), len(ct)


def mlkem_scheme():
    k = oqs.KeyEncapsulation("ML-KEM-768"); pk = k.generate_keypair(); sk = k.export_secret_key()
    enc = lambda: oqs.KeyEncapsulation("ML-KEM-768").encap_secret(pk)
    ct, _ = enc()
    dec = lambda: oqs.KeyEncapsulation("ML-KEM-768", secret_key=sk).decap_secret(ct)
    kg = lambda: oqs.KeyEncapsulation("ML-KEM-768").generate_keypair()
    return kg, enc, dec, len(pk), len(ct)


def xwing_style():
    """ML-KEM-768 + X25519 with a SHA3-256 combiner (structure of X-Wing; not byte-compatible)."""
    xs = X25519PrivateKey.generate(); xp = raw(xs.public_key())
    k = oqs.KeyEncapsulation("ML-KEM-768"); mp = k.generate_keypair(); msk = k.export_secret_key()
    def enc():
        e = X25519PrivateKey.generate(); ssx = e.exchange(X25519PublicKey.from_public_bytes(xp))
        ct, ssm = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(mp)
        return ct + raw(e.public_key()), core._h(b"xw", ssm, ssx, raw(e.public_key()), xp)
    ct, _ = enc()
    def dec():
        ssm = oqs.KeyEncapsulation("ML-KEM-768", secret_key=msk).decap_secret(ct[:-32])
        ssx = xs.exchange(X25519PublicKey.from_public_bytes(ct[-32:]))
        return core._h(b"xw", ssm, ssx, ct[-32:], xp)
    def kg():
        X25519PrivateKey.generate(); oqs.KeyEncapsulation("ML-KEM-768").generate_keypair()
    return kg, enc, dec, len(xp) + len(mp), len(ct)


def abeersss_scheme(psk=b""):
    pk, sk = core.keygen(); ct, _ = core.encaps(pk, psk)
    return core.keygen, (lambda: core.encaps(pk, psk)), (lambda: core.decaps(sk, ct, psk)), len(pk.to_bytes()), len(ct.to_bytes())


SCHEMES = {
    "X25519 (classical only)": (x25519_scheme, 1, "ECDH"),
    "ML-KEM-768 (PQ only)": (mlkem_scheme, 1, "Module-LWE"),
    "X-Wing-style hybrid": (xwing_style, 2, "ECDH + Module-LWE"),
    "ABEERSSS": (abeersss_scheme, 3, "ECDH + Module-LWE + Goppa decoding"),
    "ABEERSSS + PSK": (lambda: abeersss_scheme(os.urandom(32)), 4, "above + 256-bit PSK"),
}

if __name__ == "__main__":
    res = {}
    for name, (mk, n_assump, assumps) in SCHEMES.items():
        kg, enc, dec, pkl, ctl = mk()
        res[name] = {"independent_assumptions": n_assump, "assumptions": assumps,
                     "public_key_bytes": pkl, "ciphertext_bytes": ctl,
                     "keygen": timeit(kg, 30), "encaps": timeit(enc, 500), "decaps": timeit(dec, 500)}
        print(name, json.dumps(res[name]), flush=True)
    # binomial 95% CI for the broken-component simulation (n = 1024 keys x 256 bits)
    r = json.load(open("results/results.json"))["T7_break_simulation"]
    n = 1024 * 256
    ci = {k: [round(v["adversary_bit_accuracy"] - 1.96 * (0.25 / n) ** .5, 4),
              round(v["adversary_bit_accuracy"] + 1.96 * (0.25 / n) ** .5, 4)] for k, v in r.items()}
    res["_break_simulation_ci95"] = ci
    res["_environment"] = {"liboqs": oqs.oqs_version(), "cpu": "Intel Xeon @ 2.10GHz (AVX2)", "python": sys.version.split()[0]}
    json.dump(res, open("results/baselines.json", "w"), indent=2)
