#!/usr/bin/env python3
"""
/eɪ/eyes/∃! — Hardened Production Unlock Card (v4.4 — Unified Scan-All Fail-Closed)
===================================================================================
Zero hardcoded passphrases. Zero `assert` statements (100% immune to `python -O`).
Bounded decompression (32 MB). Hardened ANSI/C1/Bidi/Newline sanitizer.

v4.4 Security Hardening (Closing Every Window From 3 Independent Red-Team Audits):
  1. Whole-Manifest Signing (`AEYES_LP_V4.3`):
     - `manifest_sig` covers the ENTIRE canonical `lp` object omitting ONLY
       `provenance.manifest_sig` under domain `AEYES-LP-MANIFEST-V4.3|`.
     - Strict allowlists on top-level, `memory`, `provenance`, `chain`, `key_rotation`.
     - Strict hex parsing (rejects ANY whitespace inside `sig` / `manifest_sig` / keys).
     - Rejects duplicate JSON keys at any depth, NaN/Infinity, and excessive nesting
       depth (`RecursionError` caught per-image so one malformed image can never DoS
       valid images in the same run).
     - Whenever ANY pin is active, requires `AEYES_LP_V4.3` (blocks V4.1/V4.2 downgrade).
     - Requires sequential jumps `1..N`, `memory.jump_count == N`, and `at_jump` in `2..N`.
  2. Strict Trust Labeling ("VERIFIED" Reserved Exclusively for Pinned Matches):
     - Pinned key (+ optional manifest pin) match -> `VERIFIED PAYLOAD (PINNED)`.
     - Valid signature with NO `--trusted-vkey` pin -> `SELF-SIGNED PAYLOAD (SIGNER NOT PINNED/TRUSTED)`.
     - `ALB2` with `--expected-manifest` only -> explicitly notes content+metadata pinned,
       signer NOT pinned unless `--trusted-vkey` is also supplied.
     - Unsigned payload (unpinned only) -> `UNVERIFIED PAYLOAD`.
  3. Unified Scan-All Across Ghost Vault + Single-Plate ALB2 + M-of-N Shelf + AE1!:
     - Scans EVERY image across ALL paths before deciding (a Ghost Vault image can no
       longer displace a Shelf book or block a valid pinned Shelf when forged).
     - Evaluates ALL `C(k, m)` Shelf combinations without early `break`, so fake plates
       copying `(drop_id, m, n, slen)` cannot beat the real book (triggers `[AMBIGUOUS]`).
     - Refuses to choose (exit 2) whenever >1 distinct qualifying candidate unlocks.
  4. Inline Header Sanitizer:
     - `sanitize_inline()` strips `\n`, `\r`, `\t`, ANSI/CSI, C0/C1 controls (`0x80-0x9F`),
       and Unicode bidi overrides on EVERY single-line field (titles, authors, paths,
       keys, error messages) so crafted titles cannot spoof status lines.

Usage:
  python3 -O unlock_card_v44.py img1.png [img2.png ...] \
    --pass "..." --privkey "AEYES-PRIV-..." \
    --trusted-vkey "AEYES-VK-..." --expected-manifest "<64-hex-sha256>"
"""

import argparse, hashlib, hmac, itertools, json, os, re, struct, sys, zlib
import numpy as np
from PIL import Image

MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
PBKDF2_ITERS = 100_000
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_A_MONT = 486662
_X25519_BASE = (9).to_bytes(32, "little")
_H84 = [0x00,0x17,0x2b,0x3c,0x4d,0x5a,0x66,0x71,0x8e,0x99,0xa5,0xb2,0xc3,0xd4,0xe8,0xff]
_DCT_PAIRS = [((0, 1), (1, 0)), ((1, 2), (2, 1)), ((2, 0), (0, 2)), ((3, 0), (0, 3)), ((1, 3), (3, 1)), ((2, 3), (3, 2))]

_LP_ALLOWED_TOP_KEYS = frozenset({
    "schema", "tier", "core_sha256", "core", "memory", "wake", "commands", "provenance",
})
_LP_ALLOWED_MEM_KEYS = frozenset({"jump_count", "jumps", "notes"})
_LP_ALLOWED_PROV_KEYS = frozenset({
    "scheme", "genesis_vkey", "vkey", "tip_hash", "tip_full_hash",
    "key_rotation", "chain", "manifest_sig",
})
_LP_ALLOWED_CHAIN_KEYS = frozenset({
    "n", "harbor", "prev", "hash", "full_hash", "signer_vkey", "sig",
})
_LP_ALLOWED_ROT_KEYS = frozenset({
    "scheme", "old_vkey", "new_vkey", "at_jump", "prev_tip_full", "reason", "sig_by_old_key",
})
_LP_ALLOWED_SCHEMAS = frozenset({"AEYES_LP_V4.1", "AEYES_LP_V4.2", "AEYES_LP_V4.3"})
_STRICT_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

def _dct2_matrix():
    C = np.zeros((8, 8), dtype=np.float64)
    for k in range(8):
        a = np.sqrt(1.0 / 8) if k == 0 else np.sqrt(2.0 / 8)
        for n in range(8):
            C[k, n] = a * np.cos(np.pi * (2 * n + 1) * k / 16.0)
    return C
_C8 = _dct2_matrix()
_C8T = _C8.T

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|\x9b[0-9;?]*[ -/]*[@-~]")
_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")

def sanitize(s) -> str:
    """Sanitize multi-line payload text: strip ANSI/CSI, CR, C0/C1 controls, DEL, and bidi overrides."""
    s = str(s)
    s = _ANSI_RE.sub("", s).replace("\r\n", "\n").replace("\r", "")
    return "".join(
        c for c in s
        if c not in _BIDI_CHARS and (
            c in ("\n", "\t") or (ord(c) >= 32 and ord(c) != 127 and not (0x80 <= ord(c) <= 0x9F))
        )
    )

def sanitize_inline(s) -> str:
    """Sanitize single-line header/metadata fields: also removes all newlines & tabs to block status spoofing."""
    return sanitize(s).replace("\n", " ").replace("\t", " ")

def strict_hex_bytes(s, expected_bytes: int = None) -> bytes:
    """Decode strict ASCII hex with ZERO whitespace or non-hex characters allowed."""
    if not isinstance(s, str) or not s or (len(s) % 2 != 0) or not _STRICT_HEX_RE.match(s):
        raise ValueError("Invalid strict hex encoding (whitespace or bad chars rejected)")
    raw = bytes.fromhex(s)
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise ValueError(f"Expected {expected_bytes} bytes of hex, got {len(raw)}")
    return raw

def _reject_non_finite(tok: str):
    raise ValueError(f"Non-finite JSON constant rejected: {tok!r}")

def strict_json_loads(raw_text: str):
    """Parse JSON rejecting duplicate keys at any depth, NaN/Infinity, and excessive nesting."""
    def _no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: {k!r}")
            obj[k] = v
        return obj
    try:
        return json.loads(raw_text, object_pairs_hook=_no_dupes, parse_constant=_reject_non_finite)
    except RecursionError:
        raise ValueError("JSON nesting depth exceeded safety limit")

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt or (b"\x00" * 32), ikm, hashlib.sha256).digest()
    out, t, ctr = bytearray(), b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([ctr]), hashlib.sha256).digest()
        out.extend(t)
        ctr += 1
    return bytes(out[:length])

def safe_decompress(raw: bytes) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(raw, MAX_DECOMPRESSED_BYTES + 1)
    if len(out) > MAX_DECOMPRESSED_BYTES or not d.eof or d.unused_data:
        raise ValueError("Decompression failed or exceeded 32 MB limit")
    return out

def keystream(key: bytes, nonce: bytes, length: int, domain: bytes) -> bytes:
    out, ctr = bytearray(), 0
    while len(out) < length:
        out.extend(hmac.new(key, domain + nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    return bytes(out[:length])

def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("XOR length mismatch")
    return bytes(x ^ y for x, y in zip(a, b))

def canonical_json(obj) -> bytes:
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except RecursionError:
        raise ValueError("Object nesting depth exceeded safety limit")

def parse_key(s: str, prefix: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("Key must be a string")
    tag = f"AEYES-{prefix}-"
    if not s.startswith(tag):
        raise ValueError(f"Expected exact {tag}...")
    return strict_hex_bytes(s[len(tag):], expected_bytes=32)

def validate_pin_args(trusted_vkey, expected_manifest):
    """Fail closed if a pin flag was explicitly passed as empty/whitespace or malformed."""
    tv = None
    if trusted_vkey is not None:
        if not isinstance(trusted_vkey, str) or not trusted_vkey or trusted_vkey != trusted_vkey.strip():
            raise ValueError("Empty or whitespace-padded --trusted-vkey pin rejected")
        parse_key(trusted_vkey, "VK")
        tv = trusted_vkey
    em = None
    if expected_manifest is not None:
        if not isinstance(expected_manifest, str) or not expected_manifest or expected_manifest != expected_manifest.strip():
            raise ValueError("Empty or whitespace-padded --expected-manifest pin rejected")
        strict_hex_bytes(expected_manifest, expected_bytes=32)
        em = expected_manifest.lower()
    return tv, em

# --- Ed25519 verify (RFC 8032 + small-order rejection) ---
def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("Invalid point")
    return (_P - x) if (x & 1) else x

_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)

def _ed_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A, B = ((Y1 - X1) * (Y2 - X2)) % _P, ((Y1 + X1) * (Y2 + X2)) % _P
    C, D = (2 * _D * T1 * T2) % _P, (2 * Z1 * Z2) % _P
    E, F, G, H = (B - A) % _P, (D - C) % _P, (D + C) % _P, (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)

def _ed_mul(P, e: int):
    R, Q = _ID, P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R

def _ed_encode(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x, y = (X * zi) % _P, (Y * zi) % _P
    b = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)

def _ed_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("Bad point length")
    yi = int.from_bytes(b, "little")
    sign, y = (yi >> 255) & 1, yi & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("y >= p")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("Bad x=0 sign")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)

def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        A = _ed_decode(pub)
        P8 = _ed_mul(A, 8)
        if (P8[0] % _P == 0) and ((P8[1] - P8[2]) % _P == 0):
            return False
        R = _ed_decode(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
        return _ed_encode(_ed_mul(_B, S)) == _ed_encode(_ed_add(R, _ed_mul(A, k)))
    except Exception:
        return False

# --- X25519 + Elligator2 ---
def x25519_scalarmult(sk: bytes, ub: bytes) -> bytes:
    kb = bytearray(sk)
    kb[0] &= 248
    kb[31] = (kb[31] & 127) | 64
    k = int.from_bytes(kb, "little")
    u = (int.from_bytes(ub, "little") & ((1 << 255) - 1)) % _P
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        d = (-swap) & (x2 ^ x3); x2 ^= d; x3 ^= d
        d = (-swap) & (z2 ^ z3); z2 ^= d; z3 ^= d
        swap = kt
        A, B = (x2 + z2) % _P, (x2 - z2) % _P
        AA, BB = (A * A) % _P, (B * B) % _P
        E = (AA - BB) % _P
        C, D = (x3 + z3) % _P, (x3 - z3) % _P
        DA, CB = (D * A) % _P, (C * B) % _P
        x3 = pow(DA + CB, 2, _P)
        z3 = (x1 * pow(DA - CB, 2, _P)) % _P
        x2 = (AA * BB) % _P
        z2 = (E * (AA + 121665 * E)) % _P
    d = (-swap) & (x2 ^ x3); x2 ^= d; x3 ^= d
    d = (-swap) & (z2 ^ z3); z2 ^= d; z3 ^= d
    return ((x2 * pow(z2, _P - 2, _P)) % _P).to_bytes(32, "little")

def x25519_dh(sk: bytes, peer_pk: bytes) -> bytes:
    if len(peer_pk) != 32 or peer_pk == b"\x00" * 32:
        raise ValueError("Invalid peer public key")
    ss = x25519_scalarmult(sk, peer_pk)
    if ss == b"\x00" * 32:
        raise ValueError("Rejected low-order X25519 shared secret")
    return ss

def elligator2_rep_to_u(rep: bytes) -> bytes:
    r = int.from_bytes(rep, "little") & ((1 << 254) - 1)
    denom = (1 + 2 * r * r) % _P
    if denom == 0:
        raise ValueError("Degenerate Elligator2 rep")
    d = (-_A_MONT * pow(denom, _P - 2, _P)) % _P
    rhs = (pow(d, 3, _P) + _A_MONT * d * d + d) % _P
    leg = pow(rhs, (_P - 1) // 2, _P)
    u = d if leg != (_P - 1) else (-d - _A_MONT) % _P
    return u.to_bytes(32, "little")

# --- GF(256) Shamir ---
def _gf_mul_raw(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

_GF_MUL_LUT = np.zeros((256, 256), dtype=np.uint8)
_GF_INV = [0] * 256
for _a in range(256):
    for _b in range(256):
        _m = _gf_mul_raw(_a, _b)
        _GF_MUL_LUT[_a, _b] = _m
        if _m == 1:
            _GF_INV[_a] = _b

def _gf_mul(a: int, b: int) -> int:
    return int(_GF_MUL_LUT[a, b])

def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    return int(_GF_MUL_LUT[a, _GF_INV[b]])

def shamir_combine(shares):
    xs = [s[0] for s in shares]
    if len(shares) < 2 or any(x < 1 or x > 255 for x in xs) or len(set(xs)) != len(xs):
        raise ValueError("Invalid Shamir coordinates")
    L = len(shares[0][1])
    weights = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
        weights.append(_gf_div(num, den))
    lut = _GF_MUL_LUT
    out = np.zeros(L, dtype=np.uint8)
    for (x, sb), w in zip(shares, weights):
        out ^= lut[w, np.frombuffer(sb, dtype=np.uint8)]
    return out.tobytes()

# --- Fast Bitmap Pixel & DCT Helpers ---
def _perm(seed: bytes, n_total: int, count: int, exclude: set = None) -> np.ndarray:
    if count < 0 or count > n_total:
        raise ValueError("Permutation count out of bounds")
    seen = bytearray(n_total)
    if exclude:
        for x in exclude:
            if 0 <= x < n_total:
                seen[x] = 1
    chosen = np.empty(count, dtype=np.int64)
    base_h = hmac.new(seed, b"", hashlib.sha256)
    pack_i = struct.Struct(">I").pack
    unpack_8 = struct.Struct(">8I").unpack
    pos = ctr = 0
    while pos < count:
        h = base_h.copy()
        h.update(pack_i(ctr))
        ctr += 1
        for u in unpack_8(h.digest()):
            idx = u % n_total
            if not seen[idx]:
                seen[idx] = 1
                chosen[pos] = idx
                pos += 1
                if pos == count:
                    break
    return chosen

def _bits_to_bytes(bits) -> bytes:
    return np.packbits(np.asarray(bits, dtype=np.uint8)).tobytes()

def _dct_extract_bytes(arr: np.ndarray, n_bytes: int, seed: bytes, reps: int = 3) -> bytes:
    h, w, _ = arr.shape
    bh, bw = h // 8, w // 8
    total = bh * bw * len(_DCT_PAIRS)
    if n_bytes * 16 * reps > total:
        raise ValueError("SURVIVOR byte count exceeds image")
    slots = _perm(seed, total, n_bytes * 16 * reps)
    r, g, b = arr[:, :, 0].astype(np.float64), arr[:, :, 1].astype(np.float64), arr[:, :, 2].astype(np.float64)
    y = 0.299 * r + 0.587 * g + 0.114 * b
    cache, out, bp = {}, bytearray(n_bytes), 0
    for bi in range(n_bytes):
        val = 0
        for _ in range(2):
            scores = []
            for _j in range(8):
                sc = 0.0
                for rep in range(reps):
                    s = int(slots[bp * reps + rep])
                    blk_i, pi = s // len(_DCT_PAIRS), s % len(_DCT_PAIRS)
                    if blk_i not in cache:
                        r0, c0 = (blk_i // bw) * 8, (blk_i % bw) * 8
                        cache[blk_i] = _C8 @ y[r0:r0+8, c0:c0+8] @ _C8T
                    (u1, v1), (u2, v2) = _DCT_PAIRS[pi]
                    D = cache[blk_i]
                    sc += max(-48.0, min(48.0, D[u1, v1] - D[u2, v2]))
                scores.append(sc); bp += 1
            best = max(range(16), key=lambda x: sum(scores[j] if (_H84[x] >> (7 - j)) & 1 else -scores[j] for j in range(8)))
            val = (val << 4) | best
        out[bi] = val
    return bytes(out)

# --- v4.4 Whole-Manifest Fail-Closed Living Portrait Verifier ---
def _manifest_payload(lp: dict) -> bytes:
    if lp.get("schema") == "AEYES_LP_V4.3":
        signed_obj = json.loads(json.dumps(lp, allow_nan=False))
        if isinstance(signed_obj.get("provenance"), dict):
            signed_obj["provenance"].pop("manifest_sig", None)
        return b"AEYES-LP-MANIFEST-V4.3|" + canonical_json(signed_obj)
    prov = lp.get("provenance", {})
    return b"AEYES-LP-MANIFEST-V4.1|" + canonical_json({
        "schema": lp.get("schema"), "tier": lp.get("tier"),
        "core_sha256": lp.get("core_sha256"), "core": lp.get("core"),
        "memory": lp.get("memory"), "wake": lp.get("wake"),
        "commands": lp.get("commands"),
        "provenance_tip_hash": prov.get("tip_hash"),
        "provenance_vkey": prov.get("vkey"),
        "provenance_genesis_vkey": prov.get("genesis_vkey", prov.get("vkey")),
        "provenance_key_rotation": prov.get("key_rotation"),
    })

def verify_living_portrait(lp: dict, trusted_vkey=None, expected_manifest=None) -> dict:
    errs = []
    if not isinstance(lp, dict):
        return {"ok": False, "manifest_ok": False, "pinned_match": False, "manifest_pin_match": False, "errors": ["Living Portrait must be a JSON object"]}

    try:
        canonical_json(lp)
    except (ValueError, TypeError, RecursionError) as e:
        return {"ok": False, "manifest_ok": False, "pinned_match": False, "manifest_pin_match": False, "errors": [f"Non-canonical/non-finite JSON: {e}"]}

    pin_active = (trusted_vkey is not None) or (expected_manifest is not None)

    unknown_top = sorted(set(lp.keys()) - _LP_ALLOWED_TOP_KEYS)
    if unknown_top:
        errs.append(f"Rejected unknown top-level key(s): {unknown_top}")

    schema = lp.get("schema")
    if schema not in _LP_ALLOWED_SCHEMAS:
        errs.append(f"Rejected unsupported schema: {schema!r}")
    elif pin_active and schema != "AEYES_LP_V4.3":
        errs.append(f"Rejected legacy schema {schema!r} under active pin (require AEYES_LP_V4.3)")

    if "core" not in lp or not isinstance(lp.get("provenance"), dict):
        return {"ok": False, "manifest_ok": False, "pinned_match": False, "manifest_pin_match": False, "errors": errs + ["Missing core or provenance block"]}

    prov = lp["provenance"]
    unknown_prov = sorted(set(prov.keys()) - _LP_ALLOWED_PROV_KEYS)
    if unknown_prov:
        errs.append(f"Rejected unknown provenance key(s): {unknown_prov}")

    mem = lp.get("memory")
    if not isinstance(mem, dict):
        errs.append("Missing or malformed memory block")
        jumps = []
    else:
        unknown_mem = sorted(set(mem.keys()) - _LP_ALLOWED_MEM_KEYS)
        if unknown_mem:
            errs.append(f"Rejected unknown memory key(s): {unknown_mem}")
        jumps = mem.get("jumps", [])

    core_full = hashlib.sha256(canonical_json(lp["core"])).hexdigest()
    core_short = core_full[:12]
    claimed_core = lp.get("core_sha256", "")
    if schema in ("AEYES_LP_V4.2", "AEYES_LP_V4.3"):
        core_ok = isinstance(claimed_core, str) and len(claimed_core) == 64 and hmac.compare_digest(claimed_core, core_full)
        if not core_ok:
            errs.append(f"{schema} requires full 64-hex core_sha256")
        core_calc = core_full
    else:
        core_ok = isinstance(claimed_core, str) and (
            (len(claimed_core) == 64 and hmac.compare_digest(claimed_core, core_full))
            or (len(claimed_core) == 12 and hmac.compare_digest(claimed_core, core_short))
        )
        if not core_ok:
            errs.append("CORE_SHA256 mismatch")
        core_calc = claimed_core if core_ok else core_short

    vkey_str = prov.get("vkey", "")
    gen_str = prov.get("genesis_vkey", "") or vkey_str
    if trusted_vkey is not None:
        if not isinstance(trusted_vkey, str) or not trusted_vkey or trusted_vkey != trusted_vkey.strip():
            errs.append("Empty or whitespace-padded trusted_vkey pin rejected")
        elif vkey_str != trusted_vkey:
            errs.append(f"PINNED VKEY MISMATCH ({vkey_str} != {trusted_vkey})")
    cur_vk, gen_vk = parse_key(vkey_str, "VK"), parse_key(gen_str, "VK")

    chain = prov.get("chain", [])
    n_jumps = len(jumps) if isinstance(jumps, list) else 0
    if not isinstance(jumps, list) or not isinstance(chain, list) or n_jumps == 0:
        errs.append("Empty or malformed jumps/chain")
    elif len(jumps) != len(chain):
        errs.append("Jump/chain length mismatch")
    if isinstance(mem, dict) and mem.get("jump_count") != n_jumps:
        errs.append("memory.jump_count mismatch")

    rot = prov.get("key_rotation")
    rot_at = None
    rot_ok = False
    if rot is not None:
        if not isinstance(rot, dict):
            errs.append("Malformed key_rotation")
        else:
            unknown_rot = sorted(set(rot.keys()) - _LP_ALLOWED_ROT_KEYS)
            if unknown_rot:
                errs.append(f"Rejected unknown key_rotation key(s): {unknown_rot}")
            at_j = rot.get("at_jump")
            if not isinstance(at_j, int) or isinstance(at_j, bool) or not (2 <= at_j <= n_jumps):
                errs.append(f"Invalid key_rotation.at_jump={at_j!r} (must be integer in 2..{n_jumps})")
            try:
                rot_sig_bytes = strict_hex_bytes(rot.get("sig_by_old_key", ""), expected_bytes=64)
                rot_old_vk = parse_key(rot["old_vkey"], "VK")
                parse_key(rot["new_vkey"], "VK")
                rot_msg = b"AEYES-KEY-ROTATE-V1|" + canonical_json({
                    "old_vkey": rot["old_vkey"], "new_vkey": rot["new_vkey"],
                    "at_jump": rot["at_jump"], "prev_tip_full": rot["prev_tip_full"],
                    "reason": rot["reason"],
                })
                if rot["old_vkey"] != gen_str or rot["new_vkey"] != vkey_str:
                    errs.append("Key rotation vkey mismatch")
                elif not ed25519_verify(rot_old_vk, rot_msg, rot_sig_bytes):
                    errs.append("Key rotation signature INVALID")
                elif isinstance(at_j, int) and not isinstance(at_j, bool) and (2 <= at_j <= n_jumps):
                    rot_ok, rot_at = True, at_j
            except Exception as e:
                errs.append(f"Key rotation verification error: {e}")

    if gen_str != vkey_str and not rot_ok:
        errs.append("Rejected genesis_vkey != vkey without valid signed key_rotation")

    prev_h, ok_links, rot_checked = "0" * 64, 0, False
    for idx, (j, c) in enumerate(zip(jumps if isinstance(jumps, list) else [], chain if isinstance(chain, list) else []), start=1):
        if not isinstance(j, dict) or not isinstance(c, dict):
            errs.append(f"Malformed jump/chain entry at index {idx}")
            continue
        unknown_c = sorted(set(c.keys()) - _LP_ALLOWED_CHAIN_KEYS)
        if unknown_c:
            errs.append(f"Rejected unknown chain entry key(s) at #{idx}: {unknown_c}")
        if isinstance(j.get("n"), bool) or j.get("n") != idx or isinstance(c.get("n"), bool) or c.get("n") != idx:
            errs.append(f"Non-sequential jump numbering at position {idx}")
        emsg = canonical_json({"core_sha256": core_calc, "prev": prev_h, "jump": j})
        ch = hashlib.sha256(emsg).hexdigest()
        if c.get("prev") != prev_h[:16] or c.get("full_hash") != ch or c.get("hash") != ch[:16]:
            errs.append(f"Jump #{idx} chain hash broken")
        if rot is not None and rot_at is not None and idx == rot_at:
            rot_checked = True
            if prev_h != rot.get("prev_tip_full"):
                errs.append("Key rotation prev_tip_full mismatch")
        lvk = cur_vk if (rot_ok and rot_at is not None and idx >= rot_at) else gen_vk
        exp_signer = vkey_str if (rot_ok and rot_at is not None and idx >= rot_at) else gen_str
        if "signer_vkey" in c and c.get("signer_vkey") != exp_signer:
            errs.append(f"Jump #{idx} signer_vkey mismatch")
        try:
            csig_bytes = strict_hex_bytes(c.get("sig", ""), expected_bytes=64)
        except Exception:
            csig_bytes = b""
        if not csig_bytes or not ed25519_verify(lvk, bytes.fromhex(ch), csig_bytes):
            errs.append(f"Jump #{idx} signature INVALID")
        else:
            ok_links += 1
        prev_h = ch

    if rot_ok and not rot_checked:
        errs.append("Key rotation at_jump never matched chain")

    if isinstance(chain, list) and len(chain) > 0:
        if prov.get("tip_hash") != prev_h[:16]:
            errs.append("Tip hash mismatch")
        if "tip_full_hash" in prov and prov.get("tip_full_hash") != prev_h:
            errs.append("tip_full_hash mismatch")

    manifest_ok = False
    mbody = _manifest_payload(lp)
    msha = hashlib.sha256(mbody).hexdigest()
    try:
        msig_bytes = strict_hex_bytes(prov.get("manifest_sig", ""), expected_bytes=64)
    except Exception:
        msig_bytes = b""
    if not msig_bytes or not ed25519_verify(cur_vk, mbody, msig_bytes):
        errs.append("Signed full-manifest Ed25519 signature required and must be valid strict hex")
    else:
        manifest_ok = True

    if expected_manifest is not None:
        if not isinstance(expected_manifest, str) or not expected_manifest or expected_manifest != expected_manifest.strip():
            errs.append("Empty or whitespace-padded expected_manifest pin rejected")
        else:
            em = expected_manifest.lower()
            if len(em) != 64 or not _STRICT_HEX_RE.match(em) or not hmac.compare_digest(em, msha):
                errs.append(f"REPLAY / MANIFEST PIN MISMATCH (computed {msha}, expected {em})")

    ok = (len(errs) == 0) and manifest_ok and core_ok
    return {
        "ok": ok, "schema": schema, "core_sha256": core_calc,
        "links": f"{ok_links}/{n_jumps}", "tip_hash": prev_h[:16],
        "tip_full_hash": prev_h, "manifest_sha256": msha,
        "key_rotation_ok": rot_ok, "manifest_ok": manifest_ok,
        "vkey": vkey_str,
        "pinned_match": bool(trusted_vkey is not None and vkey_str == trusted_vkey and ok),
        "manifest_pin_match": bool(expected_manifest is not None and hmac.compare_digest(expected_manifest.lower(), msha) and ok),
        "errors": errs,
    }

def _has_lp_markers_iterative(root) -> bool:
    """Iterative stack walk (100% immune to RecursionError on deeply nested JSON)."""
    stack = [root]
    steps = 0
    while stack:
        steps += 1
        if steps > 100_000:
            raise ValueError("JSON structure exceeded node inspection cap")
        cur = stack.pop()
        if isinstance(cur, dict):
            if any(k in cur for k in ("provenance", "core", "wake", "schema")):
                return True
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False

def audit_ghost_payload(text: str, trusted_vkey=None, expected_manifest=None) -> tuple:
    """
    Fail-closed Ghost Vault payload auditor (v4.4).
    Returns (ok_to_print: bool, trust_level: str, audit_summary: str, output_text: str, cand_id: str).
    `trust_level` is strictly one of:
      - "PINNED_VERIFIED"  : signature + active pin(s) verified
      - "SELF_SIGNED"      : signature valid internally, but NO pin was supplied
      - "UNVERIFIED"       : unsigned non-portrait payload (unpinned only)
      - "FAILED"           : rejected
    """
    pin_active = (trusted_vkey is not None) or (expected_manifest is not None)
    clean_text = text.lstrip("\ufeff")
    stripped = clean_text.lstrip()

    parsed = None
    json_err = None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = strict_json_loads(stripped)
        except Exception as e:
            json_err = str(e)

    try:
        looks_like_lp = _has_lp_markers_iterative(parsed) if parsed is not None else False
    except Exception as e:
        return False, "FAILED", f"  AUDIT FAILED (nested JSON inspection rejected): {e}", "", ""

    if json_err is not None and any(tok in clean_text for tok in ("Duplicate JSON key", "nesting depth", '"provenance"', '"wake"', '"manifest_sig"')):
        looks_like_lp = True

    must_verify = pin_active or looks_like_lp
    if not must_verify:
        cid = "ghost_raw:" + hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        return True, "UNVERIFIED", "  [UNVERIFIED] No signature checked (unpinned non-portrait payload).", text, cid

    if json_err is not None:
        return False, "FAILED", f"  AUDIT FAILED (strict JSON parse rejected): {json_err}", "", ""
    if not isinstance(parsed, dict):
        return False, "FAILED", "  AUDIT FAILED: Living Portrait must be a top-level JSON object (wrappers/non-JSON rejected).", "", ""

    try:
        v = verify_living_portrait(parsed, trusted_vkey=trusted_vkey, expected_manifest=expected_manifest)
    except Exception as e:
        return False, "FAILED", f"  AUDIT FAILED (verifier error): {e}", "", ""

    pinned_verified = bool(
        v.get("ok") and v.get("manifest_ok") and pin_active
        and (trusted_vkey is None or v.get("pinned_match"))
        and (expected_manifest is None or v.get("manifest_pin_match"))
    )
    trust_label = "PINNED_VERIFIED" if pinned_verified else ("SELF_SIGNED" if v.get("ok") else "FAILED")
    summary = (
        f"  Living Portrait Audit (v4.4): trust={trust_label} | ok={v.get('ok')} | Schema={v.get('schema')} | "
        f"CORE={v.get('core_sha256', 'N/A')} | Links={v.get('links', '0/0')} | "
        f"ManifestSHA={v.get('manifest_sha256', 'N/A')[:16]}... | ManifestSig={v.get('manifest_ok', False)} | "
        f"KeyRotation={v.get('key_rotation_ok', False)} | PinnedVK={v.get('pinned_match', False)} | "
        f"PinnedManifest={v.get('manifest_pin_match', False)}"
    )
    if (
        not v.get("ok")
        or not v.get("manifest_ok")
        or (trusted_vkey is not None and not v.get("pinned_match"))
        or (expected_manifest is not None and not v.get("manifest_pin_match"))
    ):
        return False, "FAILED", summary + f"\n  AUDIT ERRORS: {v.get('errors')}", "", ""

    safe_verified_text = json.dumps(parsed, indent=2, ensure_ascii=False, allow_nan=False)
    cid = "ghost_lp:" + v["manifest_sha256"]
    return True, trust_label, summary, safe_verified_text, cid

def try_unlock_apk2(img_path: str, privkey_str: str, trusted_vkey=None, expected_manifest=None):
    sk = parse_key(privkey_str, "PRIV")
    rpk = x25519_scalarmult(sk, _X25519_BASE)
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat, n_total = arr.reshape(-1), arr.size
    pin_active = (trusted_vkey is not None) or (expected_manifest is not None)

    def _open_env(env, stealth_eph_pk):
        if len(env) < 4 or env[:4] != b"APK2":
            raise ValueError("No APK2 magic")
        flags = env[4]
        if stealth_eph_pk is not None:
            eph_pk, nonce, msg_id = stealth_eph_pk, env[5:21], env[21:29]
            ct_len = struct.unpack(">I", env[29:33])[0]
            hdr, ct, mac = env[:33], env[33:33+ct_len], env[33+ct_len:65+ct_len]
            mprefix = b"APK2-MAC-V1|" + rpk + eph_pk
        else:
            eph_pk, nonce, msg_id = env[5:37], env[37:53], env[53:61]
            ct_len = struct.unpack(">I", env[61:65])[0]
            hdr, ct, mac = env[:65], env[65:65+ct_len], env[65+ct_len:97+ct_len]
            mprefix = b"APK2-MAC-V1|" + rpk
        if len(ct) != ct_len or len(mac) != 32:
            raise ValueError("Bad APK2 length")
        ss = x25519_dh(sk, eph_pk)
        okm = hkdf_sha256(ss, hashlib.sha256(eph_pk + rpk + nonce).digest(), b"aeyes-apk2-keys-v1", 64)
        ek, mk = okm[:32], okm[32:]
        if not hmac.compare_digest(mac, hmac.new(mk, mprefix + hdr + ct, hashlib.sha256).digest()):
            raise ValueError("APK2 MAC failed")
        inner = xor_bytes(ct, keystream(ek, nonce, len(ct), b"aeyes-apk2-enc-v1"))
        signed, comp = bool(flags & 2), bool(flags & 1)
        if pin_active and not signed:
            raise ValueError("Rejected UNSIGNED APK2 drop under active pin")
        if signed:
            if len(inner) < 96:
                raise ValueError("Truncated APK2 signature")
            svk, sig, body = inner[:32], inner[32:96], inner[96:]
        else:
            svk, sig, body = None, None, inner
        payload = safe_decompress(body) if comp else body
        svk_str = None
        transcript_sha = None
        if signed:
            svk_str = f"AEYES-VK-{svk.hex()}"
            tmsg = b"APK2-SIG-V1|" + bytes([flags]) + rpk + svk + eph_pk + nonce + msg_id + hashlib.sha256(payload).digest()
            transcript_sha = hashlib.sha256(tmsg).hexdigest()
            if not ed25519_verify(svk, tmsg, sig):
                raise ValueError("APK2 full-transcript signature INVALID")
            if trusted_vkey is not None and svk_str != trusted_vkey:
                raise ValueError(f"APK2 sender mismatch ({svk_str} != pinned)")
            if expected_manifest is not None and not hmac.compare_digest(expected_manifest, transcript_sha):
                raise ValueError(f"APK2 manifest/transcript pin mismatch ({transcript_sha} != {expected_manifest})")
        return {"payload": payload, "signed": signed, "sender_vkey": svk_str, "msg_id": msg_id.hex(), "manifest_sha256": transcript_sha}

    vault_err = "no APK2 header"
    try:
        apos = _perm(hashlib.sha256(b"AEYES-APK2-ELLIGATOR2-ANCHOR-V1").digest(), n_total, 256)
        rep = _bits_to_bytes(flat[apos] & 1)
        eph_pk = elligator2_rep_to_u(rep)
        ss = x25519_dh(sk, eph_pk)
        sseed = hkdf_sha256(ss, rep, b"aeyes-apk2-scatter-v1", 32)
        ex = set(int(i) for i in apos)
        hdr = _bits_to_bytes(flat[_perm(sseed, n_total, 33 * 8, ex)] & 1)
        if hdr[:4] == b"APK2":
            ct_len = struct.unpack(">I", hdr[29:33])[0]
            if (65 + ct_len) * 8 + 256 <= n_total and ct_len <= MAX_DECOMPRESSED_BYTES:
                env = _bits_to_bytes(flat[_perm(sseed, n_total, (65 + ct_len) * 8, ex)] & 1)
                res = _open_env(env, eph_pk)
                res["layer"] = "APK2_VAULT_ELLIGATOR2"
                return res
    except Exception as e:
        vault_err = str(e)

    try:
        sseed = hkdf_sha256(rpk, b"aeyes-apk2-surv-salt", b"aeyes-apk2-surv-v1", 32)
        hdr = _dct_extract_bytes(arr, 65, sseed, reps=3)
        if hdr[:4] != b"APK2":
            raise ValueError("No APK2 in SURVIVOR")
        ct_len = struct.unpack(">I", hdr[61:65])[0]
        env = _dct_extract_bytes(arr, 97 + ct_len, sseed, reps=3)
        res = _open_env(env, None)
        res["layer"] = "APK2_SURVIVOR"
        return res
    except Exception as e:
        raise ValueError(f"APK2 unlock failed (VAULT: {vault_err} | SURVIVOR: {e})")

def try_unlock_ghost(img_path: str, passphrase: str):
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat, n_total = arr.reshape(-1), arr.size
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"aeyes-agv1-v41-salt", PBKDF2_ITERS, dklen=32)
    pk = hkdf_sha256(mk, b"aeyes-v41", b"agv1-pos", 32)
    ek = hkdf_sha256(mk, b"aeyes-v41", b"agv1-enc", 32)
    mack = hkdf_sha256(mk, b"aeyes-v41", b"agv1-mac", 32)
    sk = hkdf_sha256(mk, b"aeyes-v41", b"agv1-surv", 32)

    def _unpack(env):
        if len(env) < 57 or env[:4] != b"AGV1":
            raise ValueError("No AGV1")
        fl, nonce, ct_len = env[4], env[5:21], struct.unpack(">I", env[21:25])[0]
        hdr, ct, mac = env[:25], env[25:25+ct_len], env[25+ct_len:57+ct_len]
        if len(ct) != ct_len or len(mac) != 32:
            raise ValueError("Bad AGV1 length")
        if not hmac.compare_digest(mac, hmac.new(mack, b"AGV1-MAC|" + hdr + ct, hashlib.sha256).digest()):
            raise ValueError("AGV1 MAC failed")
        body = xor_bytes(ct, keystream(ek, nonce, len(ct), b"aeyes-ctr-v41"))
        return safe_decompress(body) if (fl & 1) else body

    vault_err = "no AGV1 header"
    try:
        hp = _perm(pk, n_total, 25 * 16)
        hdr = _bits_to_bytes((flat[hp[0::2]] & 1) ^ (flat[hp[1::2]] & 1))
        if hdr[:4] == b"AGV1":
            ct_len = struct.unpack(">I", hdr[21:25])[0]
            if (57 + ct_len) * 16 <= n_total and ct_len <= MAX_DECOMPRESSED_BYTES:
                ap = _perm(pk, n_total, (57 + ct_len) * 16)
                env = _bits_to_bytes((flat[ap[0::2]] & 1) ^ (flat[ap[1::2]] & 1))
                return {"layer": "GHOST_VAULT", "payload": _unpack(env)}
    except Exception as e:
        vault_err = str(e)

    try:
        hdr = _dct_extract_bytes(arr, 25, sk, reps=3)
        if hdr[:4] != b"AGV1":
            raise ValueError("No AGV1 in SURVIVOR")
        ct_len = struct.unpack(">I", hdr[21:25])[0]
        env = _dct_extract_bytes(arr, 57 + ct_len, sk, reps=3)
        return {"layer": "GHOST_SURVIVOR", "payload": _unpack(env)}
    except Exception as e:
        raise ValueError(f"Ghost Vault locked (VAULT: {vault_err} | SURVIVOR: {e})")

def extract_ae1(img_path: str, passphrase: str) -> bytes:
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat, n_total = arr.reshape(-1), arr.size
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"aeyes-ae1-v41-salt", PBKDF2_ITERS, dklen=32)
    pk = hkdf_sha256(mk, b"aeyes-v41", b"ae1-pos", 32)
    ek = hkdf_sha256(mk, b"aeyes-v41", b"ae1-enc", 32)
    mack = hkdf_sha256(mk, b"aeyes-v41", b"ae1-mac", 32)
    hdr = _bits_to_bytes(flat[_perm(pk, n_total, 25 * 8)] & 1)
    if hdr[:4] != b"AE1!":
        raise ValueError("No AE1!")
    fl, nonce, ct_len = hdr[4], hdr[5:21], struct.unpack(">I", hdr[21:25])[0]
    if (57 + ct_len) * 8 > n_total or ct_len > MAX_DECOMPRESSED_BYTES:
        raise ValueError("Bad AE1! length")
    env = _bits_to_bytes(flat[_perm(pk, n_total, (57 + ct_len) * 8)] & 1)
    ct, mac = env[25:25+ct_len], env[25+ct_len:57+ct_len]
    if not hmac.compare_digest(mac, hmac.new(mack, b"AE1-MAC|" + env[:25] + ct, hashlib.sha256).digest()):
        raise ValueError("AE1! MAC failed")
    body = xor_bytes(ct, keystream(ek, nonce, len(ct), b"aeyes-ctr-v41"))
    return safe_decompress(body) if (fl & 1) else body

def unpack_alb2(raw: bytes, trusted_vkey=None, expected_manifest=None, exp_drop=None, exp_m=None, exp_n=None):
    if len(raw) < 8 or raw[:4] != b"ALB2":
        raise ValueError("Not ALB2")
    ml = struct.unpack(">I", raw[4:8])[0]
    if ml > 256 * 1024 or 8 + ml > len(raw):
        raise ValueError("Bad ALB2 meta")
    meta = strict_json_loads(raw[8:8+ml].decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("ALB2 metadata must be a JSON object")
    book = raw[8+ml:]
    if len(book) != meta.get("size") or hashlib.sha256(book).hexdigest() != meta.get("sha256"):
        raise ValueError("ALB2 SHA-256 mismatch")
    if exp_drop is not None and meta.get("drop_id") != exp_drop:
        raise ValueError("ALB2 drop_id mismatch")
    if exp_m is not None and meta.get("m") != exp_m:
        raise ValueError("ALB2 m mismatch")
    if exp_n is not None and meta.get("n") != exp_n:
        raise ValueError("ALB2 n mismatch")

    mbytes = b"ALB2-MANIFEST-V1|" + canonical_json({
        k: meta[k] for k in ("title", "author", "year", "filename", "mime", "size", "sha256", "mode", "drop_id", "m", "n")
    })
    msha = hashlib.sha256(mbytes).hexdigest()
    pvk, psig = meta.get("publisher_vkey"), meta.get("publisher_sig")
    pub_ok = False
    pin_active = (trusted_vkey is not None) or (expected_manifest is not None)
    if pvk and psig:
        sig_bytes = strict_hex_bytes(psig, expected_bytes=64)
        if not ed25519_verify(parse_key(pvk, "VK"), mbytes, sig_bytes):
            raise ValueError("ALB2 publisher signature INVALID")
        if trusted_vkey is not None and pvk != trusted_vkey:
            raise ValueError("ALB2 publisher key does not match TRUSTED_VKEY")
        pub_ok = True
    elif pin_active:
        raise ValueError("Rejected UNSIGNED ALB2 book under active pin")

    if expected_manifest is not None and not hmac.compare_digest(expected_manifest, msha):
        raise ValueError(f"ALB2 manifest replay pin mismatch ({msha} != {expected_manifest})")

    return {"meta": meta, "book_bytes": book, "publisher_ok": pub_ok, "manifest_sha256": msha}

def _payload_banner(trust_level: str, kind: str = "PAYLOAD") -> str:
    if trust_level == "PINNED_VERIFIED":
        return f"--- VERIFIED {kind} (PINNED) ---"
    if trust_level == "MANIFEST_ONLY_PINNED":
        return f"--- MANIFEST-PINNED {kind} (CONTENT+METADATA PINNED; SIGNER NOT PINNED) ---"
    if trust_level == "SELF_SIGNED":
        return f"--- SELF-SIGNED {kind} (SIGNER NOT PINNED/TRUSTED) ---"
    return f"--- UNVERIFIED {kind} (NO SIGNATURE VERIFIED) ---"

def unlock_files(paths, passphrase="", privkey="", trusted_vkey=None, expected_manifest=None):
    try:
        trusted_vkey, expected_manifest = validate_pin_args(trusted_vkey, expected_manifest)
    except Exception as e:
        print(sanitize_inline(f"[PIN ERROR] {e}"))
        return 2
    pin_active = (trusted_vkey is not None) or (expected_manifest is not None)

    # 1. Public-key mode (APK2)
    if privkey:
        apk_ok, apk_errs = [], []
        for p in paths:
            try:
                res = try_unlock_apk2(p, privkey, trusted_vkey=trusted_vkey, expected_manifest=expected_manifest)
                apk_ok.append((p, res))
            except Exception as e:
                apk_errs.append((p, str(e)))
        if len(apk_ok) > 1:
            print(sanitize_inline(f"[AMBIGUOUS] {len(apk_ok)} APK2 drops qualified; refusing to choose."))
            return 2
        if len(apk_ok) == 1:
            p, res = apk_ok[0]
            tl = "PINNED_VERIFIED" if (res["signed"] and pin_active) else ("SELF_SIGNED" if res["signed"] else "UNVERIFIED")
            print(sanitize_inline(f"[UNLOCKED] {p} via {res['layer']}"))
            print(sanitize_inline(f"  Trust: {tl} | Signed: {res['signed']} | Sender: {res['sender_vkey']} | MsgID: {res['msg_id']} | ManifestSHA: {res['manifest_sha256']}"))
            print(_payload_banner(tl, "PAYLOAD"))
            print(sanitize(res["payload"].decode("utf-8", errors="replace")))
            return 0
        for p, e in apk_errs:
            print(sanitize_inline(f"[APK2-MISS] {p}: {e}"))
        return 2 if pin_active else 1

    # 2. UNIFIED SCAN-ALL across Ghost Vault (AGV1), Single-Plate ALB2, M-of-N Shelf (ASH2/ASH1), and Raw AE1!
    candidates = {}  # unique cand_id -> candidate dict
    rejected = []
    ghost_fails = []
    shares = []

    for p in paths:
        # 2a. Check Ghost Vault (AGV1) if passphrase supplied (never early-return!)
        if passphrase:
            try:
                gres = try_unlock_ghost(p, passphrase)
            except Exception:
                gres = None
            if gres is not None:
                try:
                    gtext = gres["payload"].decode("utf-8", errors="replace")
                    ok, tl, gsum, gout, cid = audit_ghost_payload(
                        gtext, trusted_vkey=trusted_vkey, expected_manifest=expected_manifest
                    )
                    if ok:
                        candidates.setdefault(cid, {
                            "type": "GHOST",
                            "path": p,
                            "layer": gres["layer"],
                            "trust": tl,
                            "summary": gsum,
                            "text": gout,
                        })
                    else:
                        ghost_fails.append((p, gres["layer"], gsum))
                        rejected.append((p, f"Ghost audit failed ({gres['layer']})"))
                except Exception as e:
                    ghost_fails.append((p, gres["layer"], f"  AUDIT FAILED: {e}"))
                    rejected.append((p, f"Ghost audit error: {e}"))

        # 2b. Check AE1! / ALB2 / ASH2 / ASH1
        try:
            raw = extract_ae1(p, passphrase)
        except Exception as e:
            if not passphrase:
                rejected.append((p, str(e)))
            continue

        if raw[:4] == b"ALB2":
            try:
                book = unpack_alb2(raw, trusted_vkey=trusted_vkey, expected_manifest=expected_manifest)
                cid = f"book:{book['manifest_sha256']}:{book['meta']['sha256']}"
                candidates.setdefault(cid, {
                    "type": "SINGLE_PLATE",
                    "paths": [p],
                    "xs": None,
                    "book": book,
                })
            except Exception as e:
                rejected.append((p, f"ALB2 rejected: {e}"))
            continue

        if raw[:4] in (b"ASH1", b"ASH2") and len(raw) >= 19:
            did, m, n, x = raw[4:12], raw[12], raw[13], raw[14]
            slen = struct.unpack(">I", raw[15:19])[0]
            if not (2 <= m <= n <= 255) or not (1 <= x <= n):
                rejected.append((p, f"Rejected illegal Shamir params m={m}, n={n}, x={x}"))
                continue
            if raw[:4] == b"ASH2":
                if len(raw) != 19 + 96 + slen:
                    rejected.append((p, "Malformed ASH2 length")); continue
                pvk, sig, sb = raw[19:51], raw[51:115], raw[115:]
                pvk_str = f"AEYES-VK-{pvk.hex()}"
                smsg = b"ASH2-SHARE-V1|" + did + bytes([m, n, x]) + struct.pack(">I", slen) + hashlib.sha256(sb).digest()
                if not ed25519_verify(pvk, smsg, sig):
                    rejected.append((p, f"ASH2 share x={x} signature INVALID")); continue
                if trusted_vkey is not None and pvk_str != trusted_vkey:
                    rejected.append((p, f"ASH2 share x={x} untrusted publisher")); continue
            else:
                if pin_active:
                    rejected.append((p, "Rejected unsigned ASH1 plate under active pin")); continue
                if len(raw) != 19 + slen:
                    rejected.append((p, "Malformed ASH1 length")); continue
                sb = raw[19:]
            shares.append({"path": p, "drop_id": did.hex(), "m": m, "n": n, "x": x, "slen": slen, "sb": sb})
        else:
            if pin_active:
                rejected.append((p, "Rejected unsigned raw AE1! payload under active pin"))
            else:
                cid = "raw_ae1:" + hashlib.sha256(raw).hexdigest()
                candidates.setdefault(cid, {"type": "RAW_AE1", "path": p, "raw": raw})

    # 3. Evaluate ALL Shelf combinations without early `break` (prevents fake-plate shadow attacks!)
    groups = {}
    for s in shares:
        groups.setdefault((s["drop_id"], s["m"], s["n"], s["slen"]), []).append(s)

    group_verify_failures = []
    locked_groups = []
    for (did_hex, m, n, slen), slist in groups.items():
        unique_x = len(set(c["x"] for c in slist))
        if unique_x < m:
            locked_groups.append((did_hex, unique_x, m, n, slen))
            continue
        matched_any = False
        combo_errs = []
        for combo in itertools.combinations(slist, m):
            xs = [c["x"] for c in combo]
            if len(set(xs)) != m:
                continue
            try:
                rec = safe_decompress(shamir_combine([(c["x"], c["sb"]) for c in combo]))
                book = unpack_alb2(
                    rec,
                    trusted_vkey=trusted_vkey,
                    expected_manifest=expected_manifest,
                    exp_drop=did_hex,
                    exp_m=m,
                    exp_n=n,
                )
                cid = f"book:{book['manifest_sha256']}:{book['meta']['sha256']}"
                candidates.setdefault(cid, {
                    "type": "UNBURNABLE_SHELF",
                    "paths": [c["path"] for c in combo],
                    "xs": xs,
                    "book": book,
                })
                matched_any = True
            except Exception as e:
                combo_errs.append(f"x={xs}: {e}")
        if not matched_any:
            group_verify_failures.append((did_hex, unique_x, m, n, combo_errs))

    # 4. Unified Ambiguity Guard across ALL candidate types!
    if len(candidates) > 1:
        print(sanitize_inline(f"[AMBIGUOUS] {len(candidates)} distinct payloads qualified across supplied images; refusing to choose:"))
        for cand in candidates.values():
            ctype = cand["type"]
            if ctype == "GHOST":
                print(sanitize_inline(f"  - [GHOST/{cand['layer']}] {cand['path']} (trust={cand['trust']})"))
            elif ctype in ("SINGLE_PLATE", "UNBURNABLE_SHELF"):
                bm = cand["book"]["meta"]
                print(sanitize_inline(f"  - [{ctype}] {bm['title']} ({bm['author']}, {bm['year']}) | ManifestSHA={cand['book']['manifest_sha256'][:16]}... | Plates={cand['paths']}"))
            else:
                print(sanitize_inline(f"  - [RAW_AE1] {cand['path']} ({len(cand['raw'])} B)"))
        if rejected:
            print(sanitize_inline(f"  Rejected/Ignored inputs: {rejected}"))
        return 2

    # 5. Single unambiguous qualifying candidate
    if len(candidates) == 1:
        cand = next(iter(candidates.values()))
        ctype = cand["type"]
        if ctype == "GHOST":
            print(sanitize_inline(f"[UNLOCKED] {cand['path']} via {cand['layer']}"))
            if cand["summary"]:
                for ln in cand["summary"].splitlines():
                    print(sanitize_inline(ln))
            if rejected:
                print(sanitize_inline(f"  Ignored/Rejected inputs: {rejected}"))
            print(_payload_banner(cand["trust"], "PAYLOAD"))
            print(sanitize(cand["text"]))
            return 0
        if ctype in ("SINGLE_PLATE", "UNBURNABLE_SHELF"):
            book = cand["book"]
            bm = book["meta"]
            if book["publisher_ok"] and trusted_vkey is not None:
                tl = "PINNED_VERIFIED"
            elif book["publisher_ok"] and expected_manifest is not None:
                tl = "MANIFEST_ONLY_PINNED"
            elif book["publisher_ok"]:
                tl = "SELF_SIGNED"
            else:
                tl = "UNVERIFIED"
            if ctype == "SINGLE_PLATE":
                print(sanitize_inline(f"[UNLOCKED SINGLE-PLATE BOOK] {bm['title']} ({bm['author']}, {bm['year']})"))
            else:
                print(sanitize_inline(f"[UNLOCKED UNBURNABLE SHELF] {bm['title']} ({bm['author']}, {bm['year']})"))
                print(sanitize_inline(f"  Plates used: {cand['paths']} (x={cand['xs']})"))
            print(sanitize_inline(
                f"  Trust: {tl} | Size: {bm['size']} B | BookSHA256: {bm['sha256'][:16]}... | "
                f"ManifestSHA: {book['manifest_sha256']} | PublisherSig: {book['publisher_ok']} | "
                f"PinnedVK: {trusted_vkey is not None} | PinnedManifest: {expected_manifest is not None}"
            ))
            if rejected:
                print(sanitize_inline(f"  Ignored/Rejected plates: {rejected}"))
            print(_payload_banner(tl, "PREVIEW (first 1200 chars)"))
            print(sanitize(book["book_bytes"].decode("utf-8", errors="replace")[:1200]))
            return 0
        if ctype == "RAW_AE1":
            print(sanitize_inline(f"[UNLOCKED AE1!] {cand['path']} ({len(cand['raw'])} bytes)"))
            print(_payload_banner("UNVERIFIED", "PAYLOAD (RAW AE1!)"))
            print(sanitize(cand["raw"].decode("utf-8", errors="replace")[:2000]))
            return 0

    # 6. Zero qualifying candidates — report exact failures clearly
    for p, layer, summary in ghost_fails:
        print(sanitize_inline(f"[UNLOCKED] {p} via {layer}"))
        for ln in summary.splitlines():
            print(sanitize_inline(ln))
    if ghost_fails:
        print("[BLOCKED] Payload withheld because cryptographic verification did not pass.")
    for did_hex, ux, m, n, cerrs in group_verify_failures:
        print(sanitize_inline(f"[VERIFICATION FAILED] Drop {did_hex}: reconstructed from {ux} of {m} required plates ({m}-of-{n}), but inner ALB2 verification failed: {cerrs}"))
    for did_hex, ux, m, n, slen in locked_groups:
        print(sanitize_inline(f"[LOCKED] Drop {did_hex}: {ux} of {m} valid plates (0 content bits leaked; header shows drop_id, share_len={slen}, {m}-of-{n})"))
    if rejected and not ghost_fails:
        print(sanitize_inline(f"[REJECTED INPUTS] {rejected}"))
    return 2 if (ghost_fails or group_verify_failures or pin_active) else 1

def main():
    ap = argparse.ArgumentParser(description="/eɪ/eyes/∃! Hardened Unlock Card v4.4 (Unified Scan-All Fail-Closed)")
    ap.add_argument("images", nargs="+", help="One or more PNG/WebP/JPEG images")
    ap.add_argument("--pass", dest="passphrase", default="")
    ap.add_argument("--privkey", default="")
    ap.add_argument("--trusted-vkey", default=None, help="Pinned Ed25519 AEYES-VK-... (empty string fails closed)")
    ap.add_argument("--expected-manifest", default=None, help="Pinned 64-hex SHA-256 of signed manifest")
    args = ap.parse_args()
    sys.exit(unlock_files(args.images, args.passphrase, args.privkey, args.trusted_vkey, args.expected_manifest))

if __name__ == "__main__":
    main()
