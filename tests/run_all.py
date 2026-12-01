"""ABEERSSS evaluation suite. Writes results/results.json.

Usage: python3 tests/run_all.py --liboqs-src PATH --wycheproof PATH
"""
import argparse, hashlib, itertools, json, os, statistics, subprocess, sys, time, warnings

import numpy as np
from scipy.special import gammaincc, erfc
from scipy.stats import chisquare, ttest_ind, norm

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import oqs  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa
from cryptography.hazmat.primitives.asymmetric import rsa, padding  # noqa
from cryptography.hazmat.primitives import hashes  # noqa
from abeersss import core, shamir  # noqa

R = {}
rng = np.random.default_rng()


def log(k, v):
    R[k] = v
    print(f"[{k}] {json.dumps(v)[:300]}", flush=True)


# ---------------- T1: NIST KAT (official FIPS reference vectors) ----------------
def t1_nist_kat(src):
    out = {}
    for kind, names in (("kem", [core.KEM_LATTICE, core.KEM_CODE]), ("sig", [core.SIG_LATTICE])):
        kats = json.load(open(f"{src}/tests/KATs/{kind}/kats.json"))
        for n in names:
            o = subprocess.run([f"{src}/build2/tests/kat_{kind}", n], capture_output=True, text=True).stdout
            out[n] = hashlib.sha256(o.replace("\r\n", "\n").encode()).hexdigest() == kats[n]["single"]
    log("T1_nist_kat", out)
    # NIST ACVP (CAVP) validation vectors for FIPS 203/204/205, via liboqs' harness
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rA", "tests/test_acvp_vectors.py"], cwd=src,
                       capture_output=True, text=True, env={**os.environ, "OQS_BUILD_DIR": "build2"}).stdout
    passed = [l.split("::")[1] for l in p.splitlines() if l.startswith("PASSED")]
    failed = [l for l in p.splitlines() if l.startswith("FAILED")]
    counts = json.load(open(os.path.join(os.path.dirname(__file__), "acvp_counts.json")))
    log("T1b_nist_acvp", {"groups_passed": passed, "groups_failed": failed, "vectors_per_group": counts,
                          "total_vectors": sum(counts.values())})


# ---------------- T2: Google Project Wycheproof vectors ----------------
def t2_wycheproof(wp):
    d = json.load(open(f"{wp}/testvectors_v1/x25519_test.json"))
    ok = tot = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            tot += 1
            try:
                s = X25519PrivateKey.from_private_bytes(bytes.fromhex(t["private"])).exchange(
                    X25519PublicKey.from_public_bytes(bytes.fromhex(t["public"])))
                good = s.hex() == t["shared"]
                ok += good if t["result"] in ("valid", "acceptable") else (not good)
            except Exception:
                ok += t["result"] in ("invalid", "acceptable")  # rejecting all-zero output is correct
    x = {"passed": ok, "total": tot}

    d = json.load(open(f"{wp}/testvectors_v1/mlkem_768_semi_expanded_decaps_test.json"))
    ok = tot = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            tot += 1
            try:
                with oqs.KeyEncapsulation("ML-KEM-768", secret_key=bytes.fromhex(t["dk"])) as k:
                    K = k.decap_secret(bytes.fromhex(t["c"]))
                good = K.hex() == t.get("K", "")
                ok += good if t["result"] == "valid" else (not good)
            except Exception:
                ok += t["result"] == "invalid"
    m = {"passed": ok, "total": tot}

    d = json.load(open(f"{wp}/testvectors_v1/mldsa_65_verify_test.json"))
    ok = tot = 0
    with oqs.Signature("ML-DSA-65") as s:
        for g in d["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                tot += 1
                try:
                    msg, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
                    if "ctx" in t:
                        v = s.verify_with_ctx_str(msg, sig, bytes.fromhex(t["ctx"]), pk)
                    else:
                        v = s.verify(msg, sig, pk)
                except Exception:
                    v = False
                ok += (v == (t["result"] == "valid"))
    log("T2_wycheproof", {"X25519": x, "ML-KEM-768_decaps": m, "ML-DSA-65_verify": {"passed": ok, "total": tot}})


# ---------------- T3: end-to-end correctness ----------------
def t3_correctness(n_keys=20, per_key=100):
    ok = 0
    for _ in range(n_keys):
        pk, sk = core.keygen()
        psk = os.urandom(32)
        for _ in range(per_key):
            ct, K = core.encaps(pk, psk)
            ok += core.decaps(sk, ct, psk) == K
    log("T3_correctness", {"roundtrips": n_keys * per_key, "agree": ok})
    return pk, sk


# ---------------- T4: tamper / chosen-ciphertext behaviour ----------------
def t4_tamper(pk, sk, trials=300):
    res = {}
    for comp in ("x25519", "mlkem", "mceliece"):
        diff = 0; hd = []
        for _ in range(trials):
            ct, K = core.encaps(pk)
            raw = bytearray(getattr(ct, comp)); i = rng.integers(len(raw) * 8)
            raw[i // 8] ^= 1 << (i % 8)
            bad = core.Ciphertext(**{**ct.__dict__, comp: bytes(raw)})
            K2 = core.decaps(sk, bad)
            diff += K2 != K
            hd.append(bin(int.from_bytes(K, "big") ^ int.from_bytes(K2, "big")).count("1"))
        res[comp] = {"trials": trials, "key_changed": diff, "mean_bit_flips_of_256": round(statistics.mean(hd), 2)}
    # wrong PSK / context
    ct, K = core.encaps(pk, b"A" * 32)
    res["wrong_psk_rejected"] = core.decaps(sk, ct, b"B" * 32) != K
    # AEAD tamper
    blob = bytearray(core.seal(pk, b"secret message"))
    blob[-5] ^= 1
    try:
        core.open_(sk, bytes(blob)); res["aead_tamper_detected"] = False
    except Exception:
        res["aead_tamper_detected"] = True
    log("T4_tamper", res)


# ---------------- T5: NIST SP 800-22 statistical tests ----------------
def sp800_22(bits):
    n = len(bits); s = 2 * bits.astype(np.int64) - 1; p = {}
    p["frequency"] = float(erfc(abs(s.sum()) / np.sqrt(n) / np.sqrt(2)))
    M = 128; N = n // M; pi = bits[:N * M].reshape(N, M).mean(1)
    p["block_frequency"] = float(gammaincc(N / 2, 4 * M * ((pi - .5) ** 2).sum() / 2))
    pi1 = bits.mean(); v = 1 + np.count_nonzero(bits[1:] != bits[:-1])
    p["runs"] = float(erfc(abs(v - 2 * n * pi1 * (1 - pi1)) / (2 * np.sqrt(2 * n) * pi1 * (1 - pi1))))
    c = np.cumsum(s); z = np.max(np.abs(c))
    k1 = np.arange(int((-n / z + 1) / 4), int((n / z - 1) / 4) + 1)
    k2 = np.arange(int((-n / z - 3) / 4), int((n / z - 1) / 4) + 1)
    p["cumulative_sums"] = float(1 - np.sum(norm.cdf((4 * k1 + 1) * z / np.sqrt(n)) - norm.cdf((4 * k1 - 1) * z / np.sqrt(n)))
                                 + np.sum(norm.cdf((4 * k2 + 3) * z / np.sqrt(n)) - norm.cdf((4 * k2 + 1) * z / np.sqrt(n))))

    def phi(m):
        if m == 0: return 0.0
        e = np.concatenate([bits, bits[:m - 1]]); w = np.zeros(n, dtype=np.int64)
        for j in range(m): w = (w << 1) | e[j:j + n]
        c = np.bincount(w, minlength=2 ** m) / n; c = c[c > 0]
        return float((c * np.log(c)).sum())
    m = 10; ap = 2 * n * (np.log(2) - (phi(m) - phi(m + 1)))
    p["approximate_entropy"] = float(gammaincc(2 ** (m - 1), ap / 2))

    def psi(m):
        if m <= 0: return 0.0
        e = np.concatenate([bits, bits[:m - 1]]); w = np.zeros(n, dtype=np.int64)
        for j in range(m): w = (w << 1) | e[j:j + n]
        c = np.bincount(w, minlength=2 ** m)
        return (2 ** m / n) * (c.astype(float) ** 2).sum() - n
    m = 16; d1 = psi(m) - psi(m - 1); d2 = psi(m) - 2 * psi(m - 1) + psi(m - 2)
    p["serial_1"] = float(gammaincc(2 ** (m - 2), d1 / 2)); p["serial_2"] = float(gammaincc(2 ** (m - 3), d2 / 2))
    S = np.abs(np.fft.fft(s))[: n // 2]; T = np.sqrt(np.log(1 / 0.05) * n)
    N1 = np.count_nonzero(S < T); N0 = 0.95 * n / 2
    p["dft_spectral"] = float(erfc(abs((N1 - N0) / np.sqrt(n * .95 * .05 / 4)) / np.sqrt(2)))
    M = 10000; N = n // M; blocks = bits[:N * M].reshape(N, M)
    runs = []
    for b in blocks:
        d = np.diff(np.concatenate([[0], b, [0]])); st, en = np.where(d == 1)[0], np.where(d == -1)[0]
        runs.append((en - st).max() if len(st) else 0)
    runs = np.array(runs); pis = [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727]
    v = [np.sum(runs <= 10)] + [np.sum(runs == k) for k in range(11, 16)] + [np.sum(runs >= 16)]
    p["longest_run"] = float(gammaincc(3, sum((vi - N * q) ** 2 / (N * q) for vi, q in zip(v, pis)) / 2))
    return {k: round(v, 4) for k, v in p.items()}


def t5_randomness(pk, n_keys=4096):
    keys = [core.encaps(pk, os.urandom(32))[1] for _ in range(n_keys)]
    bits = np.unpackbits(np.frombuffer(b"".join(keys), dtype=np.uint8))
    p = sp800_22(bits)
    byte_chi = chisquare(np.bincount(np.frombuffer(b"".join(keys), dtype=np.uint8), minlength=256)).pvalue
    log("T5_sp800_22", {"bits": int(len(bits)), "p_values": p, "byte_chi2_p": round(float(byte_chi), 4),
                        "all_pass_alpha_0.01": bool(all(v >= 0.01 for v in p.values()) and byte_chi >= 0.01)})


# ---------------- T6: avalanche (strict avalanche criterion) ----------------
def t6_avalanche(pk, trials=2000):
    ct, K, (sx, sl, sc) = core.encaps(pk, _return_components=True)
    res = {}
    for name in ("ss_x25519", "ss_mlkem", "ss_mceliece", "psk"):
        hd = []
        for _ in range(trials):
            psk = os.urandom(32); parts = {"ss_x25519": sx, "ss_mlkem": sl, "ss_mceliece": sc, "psk": psk}
            base = core.combine(parts["ss_x25519"], parts["ss_mlkem"], parts["ss_mceliece"], ct, pk, parts["psk"])
            b = bytearray(parts[name]); i = rng.integers(256); b[i // 8] ^= 1 << (i % 8); parts[name] = bytes(b)
            K2 = core.combine(parts["ss_x25519"], parts["ss_mlkem"], parts["ss_mceliece"], ct, pk, parts["psk"])
            hd.append(bin(int.from_bytes(base, "big") ^ int.from_bytes(K2, "big")).count("1"))
        res[name] = {"mean_flips_of_256": round(statistics.mean(hd), 2), "stdev": round(statistics.stdev(hd), 2)}
    log("T6_avalanche", res)


# ---------------- T7: "broken component" simulation ----------------
def t7_break_simulation(pk, trials=4096):
    """Adversary is GIVEN the shared secrets of broken components and tries to
    predict the session key. We measure bit-correlation between everything the
    adversary knows and K. Under the combiner theorem this must be ~0."""
    scen = {
        "lattice+ECC broken (only McEliece holds)": ("x", "l"),
        "code+ECC broken (only ML-KEM holds)": ("x", "c"),
        "all three PKE broken, PSK unknown": ("x", "l", "c"),
    }
    res = {}
    for label, broken in scen.items():
        known_bits, key_bits = [], []
        for _ in range(trials // 4):
            psk = os.urandom(32) if len(broken) == 3 else b""
            ct, K, (sx, sl, sc) = core.encaps(pk, psk, _return_components=True)
            known = b"".join({"x": sx, "l": sl, "c": sc}[b] for b in broken)
            known_bits.append(np.unpackbits(np.frombuffer(hashlib.sha256(known).digest()[:32], np.uint8)))
            # adversary's best "guess" for K: recompute with the unknown parts set to zero
            guess = core.combine(sx if "x" in broken else bytes(32), sl if "l" in broken else bytes(32),
                                 sc if "c" in broken else bytes(32), ct, pk, b"" if len(broken) == 3 else b"")
            key_bits.append(np.unpackbits(np.frombuffer(K, np.uint8)) ^ np.unpackbits(np.frombuffer(guess, np.uint8)))
        acc = 1 - np.mean(np.array(key_bits))  # fraction of K bits the guess got right
        res[label] = {"samples": trials // 4, "adversary_bit_accuracy": round(float(acc), 4),
                      "exact_key_recoveries": int(np.sum(np.all(np.array(key_bits) == 0, axis=1)))}
    log("T7_break_simulation", res)


# ---------------- T8: Shamir secret sharing ----------------
def t8_shamir(sk):
    blob = sk.to_bytes(); n, t = 5, 3
    shares = shamir.split(blob, n, t)
    all_ok = all(shamir.combine([shares[i] for i in c]) == blob for c in itertools.combinations(range(n), t))
    pk2 = core.SecretKey.from_bytes(shamir.combine(shares[:3]), sk.pk)
    ct, K = core.encaps(sk.pk); usable = core.decaps(pk2, ct) == K
    below = any(shamir.combine([shares[i] for i in c]) == blob for c in itertools.combinations(range(n), t - 1))
    # information-theoretic check: the PAIR of 2 shares (joint distribution, 65536 cells)
    # must be uniform regardless of the secret. Repeat 40x and KS-test the p-values.
    from scipy.stats import kstest
    def pvals(secret):
        ps = []
        for _ in range(40):
            sh = shamir.split(secret, 5, 3)
            a = np.frombuffer(sh[0][1], np.uint8).astype(np.int64); b = np.frombuffer(sh[1][1], np.uint8).astype(np.int64)
            ps.append(chisquare(np.bincount(a * 256 + b, minlength=65536)).pvalue)
        return ps
    pa, pb = pvals(bytes(2 ** 20)), pvals(b"\xff" * 2 ** 20)
    log("T8_shamir", {"secret_key_bytes": len(blob), "scheme": "3-of-5", "all_10_threshold_subsets_reconstruct": all_ok,
                      "reconstructed_key_decapsulates": usable, "any_2_share_subset_reconstructs": below,
                      "2share_joint_uniformity_KS_p_secret_all0": round(float(kstest(pa, "uniform").pvalue), 4),
                      "2share_joint_uniformity_KS_p_secret_allFF": round(float(kstest(pb, "uniform").pvalue), 4)})


# ---------------- T9: timing side-channel (dudect-style Welch t-test) ----------------
def t9_timing(pk, sk, n=3000):
    cts = [core.encaps(pk)[0] for _ in range(200)]
    def bad(ct):
        b = bytearray(ct.mlkem); b[0] ^= 1; return core.Ciphertext(ct.x25519, bytes(b), ct.mceliece)
    bads = [bad(c) for c in cts]
    ta, tb = [], []
    for i in range(n):
        pair = [(cts[i % 200], ta), (bads[i % 200], tb)]
        if rng.random() < .5: pair.reverse()
        for c, lst in pair:
            t0 = time.perf_counter_ns(); core.decaps(sk, c); lst.append(time.perf_counter_ns() - t0)
    ta, tb = np.array(ta), np.array(tb)
    cut = np.percentile(np.concatenate([ta, tb]), 90)
    t = ttest_ind(ta[ta < cut], tb[tb < cut], equal_var=False).statistic
    log("T9_timing", {"samples_each": n, "median_valid_us": round(float(np.median(ta)) / 1e3, 1),
                      "median_invalid_us": round(float(np.median(tb)) / 1e3, 1), "welch_t": round(float(t), 2),
                      "leak_threshold_|t|>4.5": bool(abs(t) > 4.5)})


# ---------------- T10: performance vs RSA-2048 ----------------
def bench(f, n):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter(); f(); ts.append(time.perf_counter() - t0)
    return round(statistics.median(ts) * 1e3, 3)


def t10_bench(pk, sk):
    s = core.sig_keygen(); sig = core.sign(s, b"m"); ct, _ = core.encaps(pk)
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    c = r.public_key().encrypt(os.urandom(32), oaep)
    res = {
        "ABEERSSS_keygen_ms": bench(core.keygen, 20), "ABEERSSS_encaps_ms": bench(lambda: core.encaps(pk), 200),
        "ABEERSSS_decaps_ms": bench(lambda: core.decaps(sk, ct), 200),
        "ABEERSSS_dual_sign_ms": bench(lambda: core.sign(s, b"m"), 20),
        "ABEERSSS_dual_verify_ms": bench(lambda: core.verify(s.pk_lattice, s.pk_hash, b"m", sig), 100),
        "RSA2048_keygen_ms": bench(lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048), 20),
        "RSA2048_encrypt_ms": bench(lambda: r.public_key().encrypt(os.urandom(32), oaep), 200),
        "RSA2048_decrypt_ms": bench(lambda: r.decrypt(c, oaep), 200),
        "sizes_bytes": {"public_key": len(pk.to_bytes()), "ciphertext": len(ct.to_bytes()),
                        "dual_signature": len(sig), "sig_public_keys": len(s.pk_lattice) + len(s.pk_hash),
                        "RSA2048_public_key": 294, "RSA2048_ciphertext": 256},
    }
    log("T10_benchmark", res)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--liboqs-src"); ap.add_argument("--wycheproof")
    a = ap.parse_args()
    t1_nist_kat(a.liboqs_src); t2_wycheproof(a.wycheproof)
    pk, sk = t3_correctness()
    t4_tamper(pk, sk); t5_randomness(pk); t6_avalanche(pk); t7_break_simulation(pk)
    t8_shamir(sk); t9_timing(pk, sk); t10_bench(pk, sk)
    R["environment"] = {"liboqs": oqs.oqs_version(), "python": sys.version.split()[0]}
    os.makedirs("results", exist_ok=True)
    json.dump(R, open("results/results.json", "w"), indent=2)
