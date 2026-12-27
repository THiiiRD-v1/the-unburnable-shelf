# The Unburnable Shelf — Cryptographic & Steganographic Specification (`v4.4`)

This document specifies the binary container formats, cryptographic primitives, steganographic embedding layer, and fail-closed verification rules used by **The Unburnable Shelf — First Edition** (`index.html` Pocket Shelf PWA and `tools/unlock_card_v44.py`).

---

## 1. Cryptographic Primitives (Zero External Crypto Libraries)

Both the Python CLI (`tools/`) and the standalone browser/mobile PWA (`index.html`) implement identical, independently self-tested primitives:

* **Hash & MAC:** SHA-256, SHA-512, HMAC-SHA256, RFC 5869 HKDF-SHA256.
* **Key Derivation:** PBKDF2-HMAC-SHA256 (`100,000` iterations; empty passphrase `""` for Open-Access public books).
* **Stream Cipher + Integrity (Encrypt-then-MAC):** Counter-mode HMAC-SHA256 keystream (`aeyes-ctr-v41`) authenticated with HMAC-SHA256 (`AE1-MAC|` / `AGV1-MAC|`).
* **Signatures:** Pure RFC 8032 **Ed25519** with strict small-order public-key rejection (`8*A != identity`) and strict canonical `S < L` enforcement.
* **Secret Sharing:** Exact byte-wise **Shamir Secret Sharing** over **GF(256)** using the AES irreducible polynomial `0x11B` (`x^8 + x^4 + x^3 + x + 1`). Coordinates are strictly bounded to `1 <= x <= n <= 255` and thresholds to `2 <= m <= n`.
* **Bounded Decompression:** RFC 1950 `zlib` (`deflate`) streams are capped at **`32 MB`** (`MAX_DECOMPRESSED_BYTES`) to neutralize decompression bombs.

---

## 2. Container Formats

### 2.1 Outer Pixel Container (`AE1!`)
```text
AE1!(4) | flags(1, bit0=zlib) | nonce(16) | ct_len(4, BE) | ciphertext(ct_len) | hmac_sha256(32)
```
Bits are scattered across RGB channel indices via a CSPRNG rejection-sampled permutation keyed from `HKDF(PBKDF2(passphrase, "aeyes-ae1-v41-salt"), "aeyes-v41", "ae1-pos")`.

### 2.2 Single-Plate Book Envelope (`ALB2`)
```text
ALB2(4) | meta_len(4, BE, <=262144) | canonical_meta_json(meta_len) | raw_book_bytes(size)
```
When signed by a publisher, `publisher_sig` is an Ed25519 signature over:
```text
"ALB2-MANIFEST-V1|" || canonical_json({
  title, author, year, filename, mime, size, sha256, mode, drop_id, m, n
})
```
Verification checks exact byte length, full SHA-256 of `raw_book_bytes`, canonical strict JSON (rejecting duplicate keys, `NaN`/`Infinity`, and deep nesting), Ed25519 signature validity, and—when pinned—exact match against `--trusted-vkey` and/or `--expected-manifest`.

### 2.3 Signed Shamir Triptych Plates (`ASH2`)
For an M-of-N gallery (First Edition Flagship volumes use `M=2, N=3`), the complete `ALB2` envelope is first compressed with `zlib` (level 9) and then split via GF(256) Shamir into `N` uniform-random shares of equal length. Each folio embeds:
```text
ASH2(4) | drop_id(8) | m(1) | n(1) | x(1) | share_len(4, BE) | pub_vk(32) | share_sig(64) | share_bytes(share_len)
```
Where `share_sig` is an Ed25519 signature over:
```text
"ASH2-SHARE-V1|" || drop_id || bytes([m, n, x]) || u32be(share_len) || sha256(share_bytes)
```
* Any single folio (`1 of 2`) leaks **0 content bits** of the compressed `ALB2` book; the header exposes only routing metadata (`drop_id`, `m`, `n`, `x`, `share_len`) and the publisher's public key.
* Any `M` valid folios from the same `(drop_id, m, n, share_len)` group reconstruct the exact compressed `ALB2` stream via Lagrange interpolation at `x=0`, and the reconstructed `ALB2` metadata must match `drop_id`, `m`, and `n`.

---

## 3. Steganographic Embedding & Mobile Raw PNG Decoding

### 3.1 CSPRNG LSB Matching (±1)
Instead of naive LSB replacement (`v & 0xFE | b`, which creates asymmetric Pair-of-Values artifacts easily flagged by blind Chi-Square and RS-Analysis), all encoders in this repository use **LSB Matching (±1)**:
* If `(v & 1) == target_bit`: channel value `v` is untouched.
* If `(v & 1) != target_bit`: `0 -> 1`, `255 -> 254`, and every interior value `1..254` steps `+1` or `-1` uniformly using CSPRNG coin flips (`os.urandom` / `crypto.getRandomValues`).
* Decoders still read `v & 1`, preserving 100% backward compatibility while cutting First Edition mean blind RS-Analysis `|p|` to **`1.34%`** across all 72 plates at **`55.54 dB`** mean PSNR.

### 3.2 Pure-JS Raw PNG Decoder (`index.html`)
Mobile browsers (especially iOS Safari on Display-P3 screens) can apply color-space conversion or premultiplied-alpha rounding when decoding a PNG through `createImageBitmap()` + `<canvas>`, shifting pixel values by `±1` and breaking LSB extraction. `index.html` implements a Pure-JS RFC 2083 Raw PNG Decoder (`decodePngRawRgb`) that parses `IHDR` + `IDAT`, inflates via bounded `DecompressionStream('deflate')`, and unfilters all 5 PNG scanline filters (`None`, `Sub`, `Up`, `Average`, `Paeth`) directly into exact RGB bytes—bypassing `<canvas>` completely.

---

## 4. `v4.4` Fail-Closed Security Properties

Verified by `tests/test_v44_security.py` (**27/27 tests**, zero `assert` statements, safe under `python3 -O`):
1. **Unified Scan-All & Ambiguity Refusal:** Scans every supplied file across all formats (`AGV1`, `ALB2`, `ASH2`/`ASH1`, raw `AE1!`) and evaluates *all* `C(k, m)` Shelf combinations without early `break`. If more than one distinct qualifying payload unlocks, the verifier refuses to silently choose (`[AMBIGUOUS]`, exit code `2`).
2. **Strict Trust Labeling:** `"VERIFIED (PINNED)"` is emitted *exclusively* when an active out-of-band key pin matches. Unpinned signed payloads are explicitly labeled `"SELF-SIGNED (SIGNER NOT PINNED)"`; unsigned payloads are blocked whenever any pin is active.
3. **Hardened Parsing & Output Sanitization:** Strict JSON parsing rejects duplicate keys, `NaN`/`Infinity`, and deep-nesting DoS; strict hex decoding rejects embedded whitespace; inline sanitization strips ANSI/CSI, C0/C1 controls (`0x80–0x9F`), Unicode bidi overrides, and newlines from metadata headers.
