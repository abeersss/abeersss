# ABEERSSS

**Algorithm-diverse, Bound Encapsulation with Entropy-Robust Secret Sharing & Signatures**
Designed by **Dr. Abeer Alshammari** ([@abeersss](https://github.com/abeersss)) · Research prototype · v1 · December 2026

> In late 2026, rumors spread that an AI lab had broken RSA-2048, and 21 cryptographers formed the
> Cryptography Incident Review Group (CIRG) to coordinate the response. Whether or not that rumor holds,
> it shows the real risk: **betting everything on one hard math problem.** ABEERSSS is built so that a
> break of any single math family (by quantum computers, new algorithms, or AI-assisted cryptanalysis) doesn't expose your data.

## The idea in one picture

```
               ┌── ML-KEM-768          (lattices, NIST FIPS 203)
 session key ◄─┼── Classic McEliece    (error-correcting codes, unbroken since 1978)
  = SHA3(all)  ├── X25519              (elliptic curves, RFC 7748)
               └── your secret PSK     (256-bit, known only to you)

 authenticity: ML-DSA-65 (lattice)  AND  SLH-DSA (hash-only)    : both must verify
 key custody : Shamir 3-of-5 split of the private key            : 2 stolen shares reveal nothing
```

To recover a session key, an attacker has to break **lattices AND codes AND elliptic curves**, **and** steal the PSK.
See [`PROOF.md`](PROOF.md) for the security reductions.

## Results (liboqs 0.16.0 @ `3a9a81e`, `results/results.json`)

| Test | Dataset / method | Result |
|---|---|---|
| NIST ACVP validation | 389 official FIPS 203/204/205 vectors (10 groups) | **10/10 groups pass** |
| NIST KAT | liboqs reference KATs: ML-KEM-768, McEliece-348864, ML-DSA-65 | **3/3 match** |
| Google Wycheproof | X25519 (518), ML-KEM-768 decaps (9), ML-DSA-65 verify (210) | **737/737 pass** |
| Correctness | 2,000 encaps/decaps round trips, 20 key pairs | **2000/2000** |
| Tamper / CCA | 900 single-bit flips across all ciphertext parts | **900/900 rejected**, ~128/256 key bits change |
| Randomness | NIST SP 800-22 (9 tests) on 1,048,576 key bits | **all p ≥ 0.01** |
| Baselines | X25519, ML-KEM-768, X-Wing-style hybrid (`tests/baselines.py`) | see `results/baselines.json` |
| Avalanche | 1-bit flips in each input (2,000 each) | 127.5–128.0 of 256 bits flip (ideal: 128) |
| Broken-component simulation | attacker given the secrets of 2 (or all 3) broken KEMs | **50.0% bit accuracy (= guessing), 0 recoveries** |
| Shamir 3-of-5 | 8,936-byte private key | all 10 subsets reconstruct · no 2-share subset does · joint uniformity KS p = 0.19 / 0.90 |
| Timing side channel | dudect-style Welch t-test, 3,000 samples each | t = 0.25 (no leak at threshold 4.5) |

**Independent reproduction of a known verifier flaw:** on our AVX2 machine, liboqs **0.14.0** ML-DSA-65 accepted **41 malformed
Wycheproof signatures** (missing z-norm check, FIPS 204 Alg. 8 line 13) and rejected 1 valid one. The same counts were reported for
0.12.0–0.15.0 in [liboqs issue #2721](https://github.com/open-quantum-safe/liboqs/issues/2721) (20 Nov 2026). liboqs 0.16.0 and the
independent `dilithium-py` pass all 210. ABEERSSS refuses liboqs < 0.16, and its dual signatures stop one faulty verifier from letting a forgery through on its own.

### Performance (median, single core, Python wrapper)

| | ABEERSSS | RSA-2048 |
|---|---|---|
| Key generation | 30.6 ms | 34.7 ms |
| Encapsulate / encrypt | 0.61 ms | 0.03 ms |
| Decapsulate / decrypt | 1.03 ms | 0.34 ms |
| Public key | 262,348 B | 294 B |
| Ciphertext | 1,228 B | 256 B |
| Dual sign / verify | 25.4 ms / 1.3 ms | not applicable |

The trade-off is a large public key (from McEliece), which suits long-term keys exchanged once (archives, VPN gateways, firmware, government records).

## Paper

Full paper with formal proofs and evaluation: [`paper/abeersss.pdf`](paper/abeersss.pdf) (LaTeX source alongside).

## Run it

```bash
./scripts/setup.sh          # builds liboqs 0.16 (+ tests), fetches Wycheproof
source scripts/env.sh
python3 tests/run_all.py --liboqs-src third_party/liboqs --wycheproof third_party/wycheproof
```

```python
from abeersss import core
pk, sk = core.keygen()
psk = b"32-byte secret only you hold....."
blob = core.seal(pk, b"hello world", psk=psk)
assert core.open_(sk, blob, psk=psk) == b"hello world"
```

## Honest limits
* No algorithm can be *proven* unbreakable outright. ABEERSSS has **reductions**: it stays secure as long as **at least one** of four independent assumptions holds.
* The algorithm is **public by design** (Kerckhoffs's principle). The only secrets are keys.
* This is a research prototype that needs independent cryptanalysis before production use. The Python glue isn't constant-time.

## License
MIT © 2026 Abeer Alshammari
