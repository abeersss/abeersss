# ABEERSSS — Security Proofs (sketch level, for peer review)

Author: Dr. Abeer Alshammari. Status: research prototype, **not yet peer-reviewed**.

Notation: `H` = SHA3-256 with injective length-prefixed encoding `⟨·⟩`.
Components: `KEM_L` = ML-KEM-768, `KEM_C` = Classic McEliece-348864,
`KEM_X` = X25519 DH-KEM (ephemeral key = ciphertext). Optional pre-shared key `psk`.

```
K = H( VERSION, ss_L, ss_C, ss_X, ct_X, pk_X, H(ct_L‖ct_C‖ct_X), H(pk_L‖pk_C‖pk_X), psk, ctx )
```

## Theorem 1 — Robust combiner (at-least-one-secure)
In the random-oracle model (ROM), for any IND-CCA2 adversary **A** against ABEERSSS making
`q_D` decapsulation and `q_H` hash queries, and for **each** i ∈ {L, C, X}, there is an adversary **B_i** with

```
Adv^{IND-CCA2}_{ABEERSSS}(A) ≤ Adv^{IND-CCA2}_{KEM_i}(B_i) + (q_H + q_D) / 2^256
```

(For `KEM_X`, read the Strong-DH / Gap-DH advantage, since X25519 is not itself a KEM.)

**Proof sketch.** Standard game hops following Giacon–Heuer–Poettering (PKC 2018) and the X-Wing analysis (Barbosa et al., 2024).
1. **G0**: real IND-CCA2 game.
2. **G1**: replace the challenge `ss_i*` with a uniform string. **B_i** embeds its own challenge `(pk_i, ct_i*, ss_i*)`, generates the other two key pairs itself, and answers decapsulation queries:
   * if `ct_i ≠ ct_i*`: query its own decapsulation oracle for `ss_i`, then compute the other two shared secrets with its own secret keys.
   * if `ct_i = ct_i*` but the full ciphertext differs: the RO input differs because the **entire** ciphertext is hashed under an injective encoding. **B_i** answers with a lazily sampled random value and keeps it consistent with the RO table.
3. In G1, `K*` is the RO output on an input that includes a uniform 256-bit secret the adversary has never seen, so it is uniform unless **A** queries `H` on that exact input. That happens with probability ≤ q_H / 2^256.

Because this holds for **every** i, **A** has to break **all three** assumptions to win:
module-LWE (lattices), binary Goppa decoding (codes) and Gap-DH on Curve25519.

## Theorem 2 — PSK layer (secret known only to the user)
If `psk` is uniform in {0,1}^256 and unknown to the adversary, then even an adversary who is **given**
`ss_L, ss_C, ss_X` (every public-key component broken) has

```
Adv ≤ q_H / 2^256   (classical ROM)
Adv ≲ O(q_H^2 / 2^256) (quantum: Grover-style search, so ≈128-bit post-quantum security)
```

This is the honest version of "unknown to attackers": the algorithm is public (Kerckhoffs's principle), and the
**key material** is unknown. Unlike a secret algorithm, it can't be reverse-engineered by AI analysis of binaries or traffic.

## Theorem 3 — Shamir t-of-n key custody (information-theoretic)
For a degree-(t−1) polynomial over GF(2^8) with uniform coefficients, any t−1 shares are uniformly
distributed and independent of the secret. This is **perfect secrecy**: no adversary, classical, quantum or AI, with any amount
of compute learns anything from t−1 shares. (Shamir, CACM 1979.)

## Theorem 4 — Dual signatures (AND-combiner)
A signature is accepted only if **both** ML-DSA-65 and SLH-DSA-SHA2-128f verify on `H(VERSION, pk_L, pk_H, msg)`.
A forgery against ABEERSSS gives a forgery against each component, so

```
Adv^{EUF-CMA}_{ABEERSSS-Sig} ≤ min( Adv_{ML-DSA}, Adv_{SLH-DSA} )
```

SLH-DSA relies **only** on hash-function security. It's the most conservative assumption in cryptography.
Our evaluation reproduced liboqs issue #2721: the 0.14.0 AVX2 ML-DSA-65 verifier accepted 41 malformed Wycheproof signatures. With dual signatures,
a verifier bug like that in one component **can't** by itself produce an accepted forgery.

## What these proofs do NOT claim
* They are reductions. They hold **if at least one** assumption holds, not unconditionally. No public-key scheme has an unconditional proof (that would resolve P vs NP).
* The ROM proof is standard. A full quantum-ROM (QROM) treatment of the combiner is left for future work.
* The Python glue isn't constant-time. Empirical timing tests (Welch t = 0.25) showed no leak at Python resolution, but a production version needs constant-time C/Rust code.
* Concrete security levels: ML-KEM-768 is NIST category 3, McEliece-348864 is category 1, X25519 is ~128-bit classical and broken by a large quantum computer, and the PSK is 256-bit (≈128-bit against Grover).
