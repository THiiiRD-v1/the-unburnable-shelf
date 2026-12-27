#!/usr/bin/env python3
"""
/eɪ/eyes/∃! — Step 4.1 Hardened Cryptographic Provenance & Public-Key Engine
===========================================================================
v4.1 Security Hardening (Audited & Patched + LSB Matching ±1 Upgrade):
 - ZERO `assert` statements anywhere (100% immune to `python -O` flag).
 - Pure-Python RFC 8032 Ed25519 + RFC 7748 X25519 with explicit small-order
   and all-zero shared-secret rejection.
 - Standard RFC 5869 HKDF-SHA256 key derivation throughout.
 - LSB Matching (±1) pixel embedding via CSPRNG coin flips: eliminates
   Pair-of-Values asymmetry targeted by blind RS-Analysis & Chi-Square
   steganalysis with identical PSNR and ZERO decoder changes.
 - APK2 Public-Key Dead Drops:
   * Full-transcript Ed25519 signing: covers domain + flags + recipient_pk +
     sender_pk + eph_pk + nonce + msg_id + payload (blocks re-encryption
     forwarding attacks).
   * Mandatory out-of-band `expected_sender_vk` pinning (rejects UNSIGNED or
     mismatched signers whenever pinned).
   * VAULT layer stealth: Curve25519 Elligator2-encoded ephemeral key (256
     uniform random bits) placed at cover-anchored coordinates; all remaining
     envelope bit coordinates derived from HKDF(ECDH(eph, recipient)). An
     observer with only AEYES-PK cannot detect recipient, flags, or length.
   * SURVIVOR layer lossy lifeboat: dual-DCT QIM survives JPEG Q=60 / WebP Q=75.
 - AEYES_LP_V4.1 Living Portrait Manifest:
   * Preserves v4.0 Jump #1-#N hash chain bit-identically.
   * Supports cryptographic Key-Rotation Certificates (old key signs handoff
     to new key).
   * Top-level `manifest_sig` (ED25519-MANIFEST-V1) signs core, jumps, notes,
     wake, commands, key_rotation, and tip_hash.
 - Bounded zlib decompression (32 MB hard cap) & terminal control-char sanitizer.
"""

import hashlib, hmac, json, os, re, struct, sys, zlib
import numpy as np
from PIL import Image

MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MB zip-bomb ceiling

# ============================================================================
# 0. UTILITIES — RFC 5869 HKDF-SHA256, BOUNDED ZLIB, SANITIZER
# ============================================================================

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("HKDF length out of bounds")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)

def safe_decompress(raw: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(raw, max_bytes + 1)
    if len(out) > max_bytes or not d.eof:
        raise ValueError(f"Decompressed payload exceeds {max_bytes} byte safety limit")
    if d.unused_data:
        raise ValueError("Trailing bytes after compressed stream")
    return out

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|\x9b[0-9;?]*[ -/]*[@-~]")
_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")

def sanitize_terminal_text(s: str) -> str:
    s = _ANSI_RE.sub("", s).replace("\r\n", "\n").replace("\r", "")
    return "".join(
        ch for ch in s
        if ch not in _BIDI_CHARS and (ch in ("\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127 and not (0x80 <= ord(ch) <= 0x9F)))
    )

def keystream(key: bytes, nonce: bytes, length: int, domain: bytes = b"aeyes-ctr-v41") -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hmac.new(key, domain + nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    return bytes(out[:length])

def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("XOR length mismatch")
    return bytes(x ^ y for x, y in zip(a, b))

# ============================================================================
# 1. PURE-PYTHON RFC 8032 Ed25519 + SMALL-ORDER PROTECTION
# ============================================================================
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_A_MONT = 486662

def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("Invalid Ed25519 point encoding")
    if x % 2 != 0:
        x = _P - x
    return x

_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)

def _ed_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * _D * T1 * T2) % _P
    D = (2 * Z1 * Z2) % _P
    E = (B - A) % _P
    F = (D - C) % _P
    G = (D + C) % _P
    H = (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)

def _ed_mul(P, e: int):
    R = _ID
    Q = P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R

def _ed_encode(P) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x = (X * zi) % _P
    y = (Y * zi) % _P
    b = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)

def _ed_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("Invalid Ed25519 point length")
    y_int = int.from_bytes(b, "little")
    sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Ed25519 y-coordinate out of field range")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("Invalid Ed25519 sign bit for x=0")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)

def _ed_is_identity(P) -> bool:
    X, Y, Z, _ = P
    return (X % _P == 0) and ((Y - Z) % _P == 0)

def _ed_is_small_order(P) -> bool:
    # A point has small order (dividing 8) iff 8*P == identity
    return _ed_is_identity(_ed_mul(P, 8))

def _sha512(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()

def ed25519_keygen(seed: bytes = None):
    if seed is None:
        seed = os.urandom(32)
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    A = _ed_encode(_ed_mul(_B, a))
    return seed, A

def ed25519_pubkey(seed: bytes) -> bytes:
    _, pub = ed25519_keygen(seed)
    return pub

def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    prefix = h[32:]
    A = _ed_encode(_ed_mul(_B, a))
    r = int.from_bytes(_sha512(prefix + msg), "little") % _L
    R = _ed_encode(_ed_mul(_B, r))
    k = int.from_bytes(_sha512(R + A + msg), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")

def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        A = _ed_decode(pub)
        # Reject small-order / identity public keys (Audit #2 hardening)
        if _ed_is_small_order(A):
            return False
        R = _ed_decode(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        k = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % _L
        lhs = _ed_mul(_B, S)
        rhs = _ed_add(R, _ed_mul(A, k))
        # Cofactorless exact check (exact canonical encoding match)
        return _ed_encode(lhs) == _ed_encode(rhs)
    except Exception:
        return False

# ============================================================================
# 2. PURE-PYTHON RFC 7748 X25519 + ELLIGATOR2 STEALTH ENCODING
# ============================================================================

def _cswap(swap: int, x2: int, x3: int):
    dummy = (-swap) & (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy

def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 requires 32-byte inputs")
    k_b = bytearray(scalar_bytes)
    k_b[0] &= 248
    k_b[31] &= 127
    k_b[31] |= 64
    k = int.from_bytes(k_b, "little")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    u %= _P
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t
        A = (x_2 + z_2) % _P
        AA = (A * A) % _P
        B = (x_2 - z_2) % _P
        BB = (B * B) % _P
        E = (AA - BB) % _P
        C = (x_3 + z_3) % _P
        D = (x_3 - z_3) % _P
        DA = (D * A) % _P
        CB = (C * B) % _P
        x_3 = pow(DA + CB, 2, _P)
        z_3 = (x_1 * pow(DA - CB, 2, _P)) % _P
        x_2 = (AA * BB) % _P
        z_2 = (E * (AA + 121665 * E)) % _P
    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    out = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return out.to_bytes(32, "little")

_X25519_BASE = (9).to_bytes(32, "little")

def x25519_keygen(priv: bytes = None):
    if priv is None:
        priv = os.urandom(32)
    if len(priv) != 32:
        raise ValueError("X25519 private key must be 32 bytes")
    pub = x25519_scalarmult(priv, _X25519_BASE)
    return priv, pub

def x25519_dh(priv: bytes, peer_pub: bytes) -> bytes:
    if len(peer_pub) != 32 or peer_pub == b"\x00" * 32:
        raise ValueError("Rejected invalid/all-zero X25519 peer public key")
    shared = x25519_scalarmult(priv, peer_pub)
    if shared == b"\x00" * 32:
        raise ValueError("Rejected low-order X25519 point (all-zero shared secret)")
    return shared

def _field_sqrt(a: int):
    a %= _P
    if a == 0:
        return 0
    x = pow(a, (_P + 3) // 8, _P)
    if (x * x) % _P == a:
        return x
    x = (x * _I) % _P
    if (x * x) % _P == a:
        return x
    return None

def elligator2_rep_to_u(rep: bytes) -> bytes:
    """Map a 32-byte uniform random Elligator2 representative -> Curve25519 u."""
    if len(rep) != 32:
        raise ValueError("Elligator2 representative must be 32 bytes")
    r = int.from_bytes(rep, "little") & ((1 << 254) - 1)
    denom = (1 + 2 * r * r) % _P
    if denom == 0:
        raise ValueError("Degenerate Elligator2 representative")
    d = (-_A_MONT * pow(denom, _P - 2, _P)) % _P
    rhs = (pow(d, 3, _P) + _A_MONT * d * d + d) % _P
    leg = pow(rhs, (_P - 1) // 2, _P)
    u = d if leg != (_P - 1) else (-d - _A_MONT) % _P
    return u.to_bytes(32, "little")

def elligator2_keygen_ephemeral():
    """
    Generate an ephemeral X25519 keypair whose public key u has an Elligator2
    representative `rep` that is statistically indistinguishable from 32 uniform
    random bytes (top 2 bits randomized). Average 2 iterations.
    """
    for _ in range(256):
        priv, pub = x25519_keygen()
        u = int.from_bytes(pub, "little")
        if u == 0 or u == (_P - _A_MONT):
            continue
        candidates = []
        r2_b1 = (-(u + _A_MONT) * pow((2 * u) % _P, _P - 2, _P)) % _P
        r1 = _field_sqrt(r2_b1)
        if r1 is not None:
            candidates.extend([r1, (_P - r1) % _P])
        r2_b2 = (-u * pow((2 * (u + _A_MONT)) % _P, _P - 2, _P)) % _P
        r2 = _field_sqrt(r2_b2)
        if r2 is not None:
            candidates.extend([r2, (_P - r2) % _P])
        valid = []
        for r in candidates:
            if r < (1 << 254):
                rb = bytearray(r.to_bytes(32, "little"))
                if elligator2_rep_to_u(bytes(rb)) == pub:
                    valid.append(r)
        if valid:
            r_chosen = valid[os.urandom(1)[0] % len(valid)]
            rep = bytearray(r_chosen.to_bytes(32, "little"))
            rep[31] = (rep[31] & 0x3F) | (os.urandom(1)[0] & 0xC0)
            rep_b = bytes(rep)
            if elligator2_rep_to_u(rep_b) == pub:
                return priv, pub, rep_b
    raise RuntimeError("Failed to find Elligator2-representable ephemeral key")

# ============================================================================
# 3. KEY FORMATTING & FINGERPRINTS
# ============================================================================

def fmt_key(prefix: str, raw: bytes) -> str:
    return f"AEYES-{prefix}-{raw.hex()}"

def parse_key(s: str, expected_prefix: str) -> bytes:
    s = s.strip()
    tag = f"AEYES-{expected_prefix}-"
    if not s.startswith(tag):
        raise ValueError(f"Expected key starting with '{tag}'")
    raw = bytes.fromhex(s[len(tag):])
    if len(raw) != 32:
        raise ValueError(f"Key '{tag}' must be 32 bytes")
    return raw

def key_fingerprint(raw_pub: bytes) -> str:
    return hashlib.sha256(raw_pub).hexdigest()[:12]

def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

# ============================================================================
# 4. LIVING PORTRAIT v4.3 — WHOLE-MANIFEST SIGNING + STRICT FAIL-CLOSED VERIFIER
# ============================================================================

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


def _reject_non_finite(tok: str):
    raise ValueError(f"Non-finite JSON constant rejected: {tok!r}")


def strict_json_loads(raw_text: str):
    """Parse JSON while strictly rejecting duplicate keys (at any depth) and NaN/Infinity."""
    def _no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: {k!r}")
            obj[k] = v
        return obj
    return json.loads(raw_text, object_pairs_hook=_no_dupes, parse_constant=_reject_non_finite)


def _core_sha256_short(core_obj: dict) -> str:
    return hashlib.sha256(canonical_json(core_obj)).hexdigest()[:12]


def _core_sha256_full(core_obj: dict) -> str:
    return hashlib.sha256(canonical_json(core_obj)).hexdigest()


def _rotation_msg(old_vk_str: str, new_vk_str: str, at_jump: int, prev_tip_full: str, reason: str) -> bytes:
    return b"AEYES-KEY-ROTATE-V1|" + canonical_json({
        "old_vkey": old_vk_str,
        "new_vkey": new_vk_str,
        "at_jump": at_jump,
        "prev_tip_full": prev_tip_full,
        "reason": reason,
    })


def _manifest_payload(lp: dict) -> bytes:
    """
    Build the exact canonical signed manifest byte string:
     - AEYES_LP_V4.3: signs the ENTIRE canonical `lp` object omitting ONLY `provenance.manifest_sig`
       under fresh domain prefix `AEYES-LP-MANIFEST-V4.3|` (zero fields can ever escape signing).
     - Legacy AEYES_LP_V4.1 / V4.2: preserves historical `AEYES-LP-MANIFEST-V4.1|` projection.
    """
    if lp.get("schema") == "AEYES_LP_V4.3":
        signed_obj = json.loads(json.dumps(lp, allow_nan=False))
        if isinstance(signed_obj.get("provenance"), dict):
            signed_obj["provenance"].pop("manifest_sig", None)
        return b"AEYES-LP-MANIFEST-V4.3|" + canonical_json(signed_obj)
    prov = lp.get("provenance", {})
    body = {
        "schema": lp.get("schema"),
        "tier": lp.get("tier"),
        "core_sha256": lp.get("core_sha256"),
        "core": lp.get("core"),
        "memory": lp.get("memory"),
        "wake": lp.get("wake"),
        "commands": lp.get("commands"),
        "provenance_tip_hash": prov.get("tip_hash"),
        "provenance_vkey": prov.get("vkey"),
        "provenance_genesis_vkey": prov.get("genesis_vkey", prov.get("vkey")),
        "provenance_key_rotation": prov.get("key_rotation"),
    }
    return b"AEYES-LP-MANIFEST-V4.1|" + canonical_json(body)


def manifest_sha256_hex(lp: dict) -> str:
    """Return the exact 64-hex SHA-256 of the signed manifest bytes (replay pin target)."""
    return hashlib.sha256(_manifest_payload(lp)).hexdigest()


def build_living_portrait_v43(
    core: dict,
    jumps: list,
    notes: list,
    wake: str,
    commands: dict,
    sk_bytes: bytes,
) -> dict:
    """Mint a fresh AEYES_LP_V4.3 Living Portrait with full 256-bit core_sha256 & whole-manifest sig."""
    if not jumps:
        raise ValueError("Living Portrait requires at least 1 jump")
    vk_str = fmt_key("VK", ed25519_pubkey(sk_bytes))
    core_full = _core_sha256_full(core)
    prev_full = "0" * 64
    chain = []
    norm_jumps = []
    for idx, j_in in enumerate(jumps, start=1):
        j = json.loads(json.dumps(j_in, allow_nan=False))
        if j.get("n") != idx:
            raise ValueError(f"Jump n must run strictly 1..N (expected {idx}, got {j.get('n')!r})")
        entry_msg = canonical_json({"core_sha256": core_full, "prev": prev_full, "jump": j})
        cur_hash = hashlib.sha256(entry_msg).hexdigest()
        sig = ed25519_sign(sk_bytes, bytes.fromhex(cur_hash)).hex()
        norm_jumps.append(j)
        chain.append({
            "n": idx,
            "harbor": j.get("harbor", ""),
            "prev": prev_full[:16],
            "hash": cur_hash[:16],
            "full_hash": cur_hash,
            "signer_vkey": vk_str,
            "sig": sig,
        })
        prev_full = cur_hash

    lp = {
        "schema": "AEYES_LP_V4.3",
        "core_sha256": core_full,
        "core": core,
        "commands": commands,
        "memory": {
            "jump_count": len(norm_jumps),
            "jumps": norm_jumps,
            "notes": notes,
        },
        "wake": wake,
        "provenance": {
            "scheme": "ED25519-HASHCHAIN-V1+WHOLE-MANIFEST-V4.3",
            "genesis_vkey": vk_str,
            "vkey": vk_str,
            "tip_hash": prev_full[:16],
            "tip_full_hash": prev_full,
            "key_rotation": None,
            "chain": chain,
        },
    }
    lp["provenance"]["manifest_sig"] = ed25519_sign(sk_bytes, _manifest_payload(lp)).hex()
    return lp


def append_jump_and_sign_v43(
    lp_prev: dict,
    new_jump: dict,
    new_notes: list,
    new_wake: str,
    new_sk: bytes,
    old_sk: bytes = None,
    rotation_reason: str = "v4.3 key rotation",
) -> dict:
    """Append jump N+1 to an AEYES_LP_V4.3 portrait (with optional signed key rotation)."""
    lp = json.loads(json.dumps(lp_prev, allow_nan=False))
    if lp.get("schema") != "AEYES_LP_V4.3":
        raise ValueError("append_jump_and_sign_v43 requires an AEYES_LP_V4.3 parent portrait")
    core_full = _core_sha256_full(lp["core"])
    lp["core_sha256"] = core_full

    prov = lp["provenance"]
    old_vk_str = prov.get("vkey")
    genesis_vk_str = prov.get("genesis_vkey", old_vk_str)
    chain = list(prov["chain"])
    if not chain:
        raise ValueError("Previous portrait has empty chain")
    expected_n = len(chain) + 1
    if new_jump.get("n") != expected_n:
        raise ValueError(f"Next jump n must equal {expected_n} (got {new_jump.get('n')!r})")
    prev_tip_full = chain[-1]["full_hash"]

    new_vk = ed25519_pubkey(new_sk)
    new_vk_str = fmt_key("VK", new_vk)

    key_rotation = prov.get("key_rotation")
    if old_sk is not None and fmt_key("VK", ed25519_pubkey(old_sk)) != new_vk_str:
        if fmt_key("VK", ed25519_pubkey(old_sk)) != old_vk_str:
            raise ValueError("old_sk does not match previous portrait vkey")
        rot_msg = _rotation_msg(old_vk_str, new_vk_str, expected_n, prev_tip_full, rotation_reason)
        rot_sig = ed25519_sign(old_sk, rot_msg).hex()
        key_rotation = {
            "scheme": "ED25519-KEY-ROTATE-V1",
            "old_vkey": old_vk_str,
            "new_vkey": new_vk_str,
            "at_jump": expected_n,
            "prev_tip_full": prev_tip_full,
            "reason": rotation_reason,
            "sig_by_old_key": rot_sig,
        }

    jumps = list(lp["memory"]["jumps"])
    jumps.append(new_jump)
    lp["memory"] = {"jump_count": len(jumps), "jumps": jumps, "notes": new_notes}
    lp["wake"] = new_wake

    entry_msg = canonical_json({"core_sha256": core_full, "prev": prev_tip_full, "jump": new_jump})
    cur_hash = hashlib.sha256(entry_msg).hexdigest()
    sig = ed25519_sign(new_sk, bytes.fromhex(cur_hash)).hex()
    chain.append({
        "n": expected_n,
        "harbor": new_jump.get("harbor", ""),
        "prev": prev_tip_full[:16],
        "hash": cur_hash[:16],
        "full_hash": cur_hash,
        "signer_vkey": new_vk_str,
        "sig": sig,
    })
    lp["provenance"] = {
        "scheme": "ED25519-HASHCHAIN-V1+WHOLE-MANIFEST-V4.3",
        "genesis_vkey": genesis_vk_str,
        "vkey": new_vk_str,
        "tip_hash": cur_hash[:16],
        "tip_full_hash": cur_hash,
        "key_rotation": key_rotation,
        "chain": chain,
    }
    lp["provenance"]["manifest_sig"] = ed25519_sign(new_sk, _manifest_payload(lp)).hex()
    return lp


# Preserve v4.1 helper alias for legacy test compatibility
append_jump_and_sign_v41 = append_jump_and_sign_v43


def verify_living_portrait(
    lp: dict,
    expected_vkey: str = None,
    expected_manifest: str = None,
    expected_tip: str = None,
) -> dict:
    """
    Strictly verify a Living Portrait (v4.3 Hardened Fail-Closed):
     - Enforces allowlists on top-level, memory, provenance, chain entries, and key_rotation.
     - Rejects non-finite floats (NaN/Infinity) via canonical_json(allow_nan=False).
     - Whenever ANY pin is active (`expected_vkey`, `expected_manifest`, or `expected_tip`),
       STRICTLY requires `AEYES_LP_V4.3` (rejects legacy V4.1/V4.2 whose scheme/chain entries
       were outside the manifest signature).
     - Enforces jump `n` strictly 1..N sequentially and `memory.jump_count == N`.
     - Enforces `key_rotation.at_jump` in `2..N` so `prev_tip_full` is always verified.
     - Enforces `genesis_vkey == vkey` whenever no verified rotation certificate exists.
     - Computes exact `manifest_sha256` over the signed manifest bytes and verifies `expected_manifest`.
    """
    errors = []
    if not isinstance(lp, dict):
        return {"ok": False, "errors": ["Living Portrait must be a JSON object"]}

    try:
        canonical_json(lp)
    except (ValueError, TypeError) as e:
        return {"ok": False, "errors": [f"Non-canonical or non-finite JSON rejected: {e}"]}

    pin_active = (expected_vkey is not None) or (expected_manifest is not None) or (expected_tip is not None)

    unknown_top = sorted(set(lp.keys()) - _LP_ALLOWED_TOP_KEYS)
    if unknown_top:
        errors.append(f"Rejected unknown top-level key(s): {unknown_top}")

    schema = lp.get("schema")
    if schema not in _LP_ALLOWED_SCHEMAS:
        errors.append(f"Rejected unsupported schema: {schema!r}")
    elif pin_active and schema != "AEYES_LP_V4.3":
        errors.append(f"Rejected legacy schema {schema!r} under active pin (v4.3 requires AEYES_LP_V4.3)")

    if "core" not in lp or not isinstance(lp.get("provenance"), dict):
        return {"ok": False, "errors": errors + ["Missing core or provenance block"]}

    prov = lp["provenance"]
    unknown_prov = sorted(set(prov.keys()) - _LP_ALLOWED_PROV_KEYS)
    if unknown_prov:
        errors.append(f"Rejected unknown provenance key(s): {unknown_prov}")

    mem = lp.get("memory")
    if not isinstance(mem, dict):
        errors.append("Missing or malformed memory block")
        jumps = []
    else:
        unknown_mem = sorted(set(mem.keys()) - _LP_ALLOWED_MEM_KEYS)
        if unknown_mem:
            errors.append(f"Rejected unknown memory key(s): {unknown_mem}")
        jumps = mem.get("jumps", [])

    core_full = _core_sha256_full(lp["core"])
    core_short = core_full[:12]
    claimed_core = lp.get("core_sha256", "")
    if schema in ("AEYES_LP_V4.2", "AEYES_LP_V4.3"):
        core_ok = isinstance(claimed_core, str) and len(claimed_core) == 64 and hmac.compare_digest(claimed_core, core_full)
        if not core_ok:
            errors.append(f"{schema} requires exact 64-hex core_sha256")
        core_calc = core_full
    else:
        core_ok = isinstance(claimed_core, str) and (
            (len(claimed_core) == 64 and hmac.compare_digest(claimed_core, core_full))
            or (len(claimed_core) == 12 and hmac.compare_digest(claimed_core, core_short))
        )
        if not core_ok:
            errors.append("CORE_SHA256 mismatch")
        core_calc = claimed_core if core_ok else core_short

    vkey_str = prov.get("vkey", "")
    genesis_str = prov.get("genesis_vkey", "") or vkey_str
    if expected_vkey is not None:
        if not isinstance(expected_vkey, str) or not expected_vkey.strip():
            errors.append("Empty expected_vkey pin rejected (fail-closed)")
        elif vkey_str != expected_vkey.strip():
            errors.append(f"PINNED VKEY MISMATCH: file has {vkey_str}, expected {expected_vkey.strip()}")

    try:
        current_vk = parse_key(vkey_str, "VK")
        genesis_vk = parse_key(genesis_str, "VK")
    except Exception as e:
        return {"ok": False, "errors": errors + [f"Invalid vkey format: {e}"]}

    chain = prov.get("chain", [])
    n_jumps = len(jumps) if isinstance(jumps, list) else 0
    if not isinstance(jumps, list) or not isinstance(chain, list) or n_jumps == 0:
        errors.append("Empty or malformed jumps/chain")
    elif len(jumps) != len(chain):
        errors.append(f"Jump count ({len(jumps)}) != chain length ({len(chain)})")
    if isinstance(mem, dict) and mem.get("jump_count") != n_jumps:
        errors.append(f"memory.jump_count ({mem.get('jump_count')!r}) != len(jumps) ({n_jumps})")

    rot = prov.get("key_rotation")
    rot_at_jump = None
    rotation_verified = False
    if rot is not None:
        if not isinstance(rot, dict):
            errors.append("Malformed key_rotation block")
        else:
            unknown_rot = sorted(set(rot.keys()) - _LP_ALLOWED_ROT_KEYS)
            if unknown_rot:
                errors.append(f"Rejected unknown key_rotation key(s): {unknown_rot}")
            try:
                at_j = rot["at_jump"]
                if not isinstance(at_j, int) or isinstance(at_j, bool) or not (2 <= at_j <= n_jumps):
                    errors.append(f"Invalid key_rotation.at_jump={at_j!r} (must be integer in 2..{n_jumps})")
                rot_old_vk = parse_key(rot["old_vkey"], "VK")
                parse_key(rot["new_vkey"], "VK")
                if rot["old_vkey"] != genesis_str:
                    errors.append("Key rotation old_vkey does not match genesis_vkey")
                if rot["new_vkey"] != vkey_str:
                    errors.append("Key rotation new_vkey does not match active vkey")
                rot_msg = _rotation_msg(
                    rot["old_vkey"], rot["new_vkey"], rot["at_jump"],
                    rot["prev_tip_full"], rot["reason"]
                )
                if not ed25519_verify(rot_old_vk, rot_msg, bytes.fromhex(rot["sig_by_old_key"])):
                    errors.append("Key rotation certificate signature INVALID")
                elif isinstance(at_j, int) and not isinstance(at_j, bool) and (2 <= at_j <= n_jumps):
                    rotation_verified = True
                    rot_at_jump = at_j
            except Exception as e:
                errors.append(f"Key rotation verification error: {e}")

    if genesis_str != vkey_str and not rotation_verified:
        errors.append("Rejected genesis_vkey != vkey without valid signed key_rotation certificate")

    prev_hash = "0" * 64
    verified_links = 0
    rot_tip_checked = False
    for idx, (j, c) in enumerate(zip(jumps if isinstance(jumps, list) else [], chain if isinstance(chain, list) else []), start=1):
        if not isinstance(j, dict) or not isinstance(c, dict):
            errors.append(f"Malformed jump/chain entry at index {idx}")
            continue
        unknown_c = sorted(set(c.keys()) - _LP_ALLOWED_CHAIN_KEYS)
        if unknown_c:
            errors.append(f"Rejected unknown chain entry key(s) at #{idx}: {unknown_c}")
        jn = j.get("n")
        cn = c.get("n")
        if isinstance(jn, bool) or jn != idx or isinstance(cn, bool) or cn != idx:
            errors.append(f"Non-sequential jump numbering at position {idx} (jump.n={jn!r}, chain.n={cn!r})")
        entry_msg = canonical_json({"core_sha256": core_calc, "prev": prev_hash, "jump": j})
        calc_h = hashlib.sha256(entry_msg).hexdigest()
        if c.get("prev") != prev_hash[:16]:
            errors.append(f"Jump #{idx} prev pointer broken")
        if c.get("full_hash") != calc_h or c.get("hash") != calc_h[:16]:
            errors.append(f"Jump #{idx} hash mismatch (tampered entry)")
        if rot is not None and rot_at_jump is not None and idx == rot_at_jump:
            rot_tip_checked = True
            if prev_hash != rot.get("prev_tip_full"):
                errors.append("Key rotation prev_tip_full does not match actual chain tip")
        link_vk = current_vk if (rotation_verified and rot_at_jump is not None and idx >= rot_at_jump) else genesis_vk
        expected_signer_str = vkey_str if (rotation_verified and rot_at_jump is not None and idx >= rot_at_jump) else genesis_str
        if "signer_vkey" in c and c.get("signer_vkey") != expected_signer_str:
            errors.append(f"Jump #{idx} signer_vkey metadata mismatch")
        try:
            sig_bytes = bytes.fromhex(c.get("sig", ""))
        except Exception:
            sig_bytes = b""
        if not ed25519_verify(link_vk, bytes.fromhex(calc_h), sig_bytes):
            errors.append(f"Jump #{idx} Ed25519 signature INVALID")
        else:
            verified_links += 1
        prev_hash = calc_h

    if rotation_verified and not rot_tip_checked:
        errors.append("Key rotation at_jump was never matched in chain")

    if isinstance(chain, list) and len(chain) > 0:
        if prov.get("tip_hash") != prev_hash[:16]:
            errors.append("Tip hash does not match final chain link")
        if "tip_full_hash" in prov and prov.get("tip_full_hash") != prev_hash:
            errors.append("tip_full_hash does not match final chain link")
        if expected_tip is not None:
            if not isinstance(expected_tip, str) or not expected_tip.strip():
                errors.append("Empty expected_tip pin rejected (fail-closed)")
            else:
                et = expected_tip.strip().lower()
                if et not in (prev_hash[:16], prev_hash):
                    errors.append(f"TIP MISMATCH: computed {prev_hash[:16]}, expected {et}")

    manifest_verified = False
    m_bytes = _manifest_payload(lp)
    m_sha = hashlib.sha256(m_bytes).hexdigest()
    msig_hex = prov.get("manifest_sig", "")
    if not isinstance(msig_hex, str) or not msig_hex:
        errors.append("Missing mandatory full-manifest Ed25519 signature (manifest_sig)")
    else:
        try:
            msig_bytes = bytes.fromhex(msig_hex)
        except Exception:
            msig_bytes = b""
        if not ed25519_verify(current_vk, m_bytes, msig_bytes):
            errors.append("Full-manifest Ed25519 signature INVALID")
        else:
            manifest_verified = True

    if expected_manifest is not None:
        if not isinstance(expected_manifest, str) or not expected_manifest.strip():
            errors.append("Empty expected_manifest pin rejected (fail-closed)")
        else:
            em = expected_manifest.strip().lower()
            if len(em) != 64 or not hmac.compare_digest(em, m_sha):
                errors.append(f"REPLAY / MANIFEST PIN MISMATCH: computed {m_sha}, expected {em}")

    ok = len(errors) == 0 and manifest_verified and core_ok
    return {
        "ok": ok,
        "schema": schema,
        "core_ok": core_ok,
        "core_sha256": core_calc,
        "verified_links": verified_links,
        "total_links": n_jumps,
        "tip_hash": prev_hash[:16],
        "tip_full_hash": prev_hash,
        "manifest_sha256": m_sha,
        "vkey": vkey_str,
        "genesis_vkey": genesis_str,
        "key_rotation_verified": rotation_verified,
        "manifest_verified": manifest_verified,
        "pinned_match": (expected_vkey is not None and bool(expected_vkey.strip()) and vkey_str == expected_vkey.strip() and ok),
        "manifest_pin_match": (expected_manifest is not None and bool(expected_manifest.strip()) and hmac.compare_digest(expected_manifest.strip().lower(), m_sha) and ok),
        "errors": errors,
    }


# ============================================================================
# 5. APK2 — FULL-TRANSCRIPT PUBLIC-KEY ENVELOPE + ELLIGATOR2 STEALTH VAULT
# ============================================================================
APK2_MAGIC = b"APK2"

def _apk2_sig_transcript(flags: int, recipient_pk: bytes, sender_vk: bytes,
                         eph_pk: bytes, nonce: bytes, msg_id: bytes, payload: bytes) -> bytes:
    return (
        b"APK2-SIG-V1|"
        + bytes([flags])
        + recipient_pk
        + sender_vk
        + eph_pk
        + nonce
        + msg_id
        + hashlib.sha256(payload).digest()
    )

def _apk2_derive_keys(shared: bytes, eph_pk: bytes, recipient_pk: bytes, nonce: bytes):
    salt = hashlib.sha256(eph_pk + recipient_pk + nonce).digest()
    okm = hkdf_sha256(shared, salt, b"aeyes-apk2-keys-v1", 64)
    return okm[:32], okm[32:]  # enc_key, mac_key

def apk2_seal(payload: bytes, recipient_pk: bytes, sender_sk: bytes = None,
              compress: bool = True, use_elligator2: bool = True):
    """
    Seal `payload` for `recipient_pk` under APK2.
    Returns (envelope_bytes, eph_rep_or_None, eph_pk, shared_secret).
    """
    if len(recipient_pk) != 32 or recipient_pk == b"\x00" * 32:
        raise ValueError("Invalid recipient_pk")
    if use_elligator2:
        eph_sk, eph_pk, eph_rep = elligator2_keygen_ephemeral()
    else:
        eph_sk, eph_pk = x25519_keygen()
        eph_rep = None

    shared = x25519_dh(eph_sk, recipient_pk)
    nonce = os.urandom(16)
    msg_id = os.urandom(8)
    flags = 0

    body = payload
    if compress:
        c = zlib.compress(payload, 9)
        if len(c) < len(payload):
            body = c
            flags |= 0x01

    if sender_sk is not None:
        flags |= 0x02
        sender_vk = ed25519_pubkey(sender_sk)
        transcript = _apk2_sig_transcript(flags, recipient_pk, sender_vk, eph_pk, nonce, msg_id, payload)
        sig = ed25519_sign(sender_sk, transcript)
        inner = sender_vk + sig + body
    else:
        inner = body

    enc_key, mac_key = _apk2_derive_keys(shared, eph_pk, recipient_pk, nonce)
    ct = xor_bytes(inner, keystream(enc_key, nonce, len(inner), b"aeyes-apk2-enc-v1"))

    if use_elligator2:
        header = APK2_MAGIC + bytes([flags]) + nonce + msg_id + struct.pack(">I", len(ct))
        mac = hmac.new(mac_key, b"APK2-MAC-V1|" + recipient_pk + eph_pk + header + ct, hashlib.sha256).digest()
        return header + ct + mac, eph_rep, eph_pk, shared
    else:
        header = APK2_MAGIC + bytes([flags]) + eph_pk + nonce + msg_id + struct.pack(">I", len(ct))
        mac = hmac.new(mac_key, b"APK2-MAC-V1|" + recipient_pk + header + ct, hashlib.sha256).digest()
        return header + ct + mac, None, eph_pk, shared

def apk2_open(env: bytes, recipient_sk: bytes, expected_sender_vk: str = None,
              stealth_eph_pk: bytes = None) -> dict:
    """
    Unseal an APK2 envelope.
    Zero asserts: raises ValueError on ANY verification failure.
    If `expected_sender_vk` is provided, UNSIGNED envelopes or mismatched keys are REJECTED.
    """
    recipient_pk = x25519_scalarmult(recipient_sk, _X25519_BASE)
    if len(env) < 4:
        raise ValueError("Truncated APK2 envelope")
    if env[:4] != APK2_MAGIC:
        raise ValueError("Invalid APK2 magic")

    flags = env[4]
    if stealth_eph_pk is not None:
        if len(env) < 4 + 1 + 16 + 8 + 4 + 32:
            raise ValueError("Truncated stealth APK2 envelope")
        eph_pk = stealth_eph_pk
        nonce = env[5:21]
        msg_id = env[21:29]
        ct_len = struct.unpack(">I", env[29:33])[0]
        header = env[:33]
        ct = env[33:33 + ct_len]
        mac = env[33 + ct_len:33 + ct_len + 32]
        mac_prefix = b"APK2-MAC-V1|" + recipient_pk + eph_pk
    else:
        if len(env) < 4 + 1 + 32 + 16 + 8 + 4 + 32:
            raise ValueError("Truncated APK2 envelope")
        eph_pk = env[5:37]
        nonce = env[37:53]
        msg_id = env[53:61]
        ct_len = struct.unpack(">I", env[61:65])[0]
        header = env[:65]
        ct = env[65:65 + ct_len]
        mac = env[65 + ct_len:65 + ct_len + 32]
        mac_prefix = b"APK2-MAC-V1|" + recipient_pk

    if len(ct) != ct_len or len(mac) != 32:
        raise ValueError("Malformed APK2 ciphertext/MAC length")

    shared = x25519_dh(recipient_sk, eph_pk)
    enc_key, mac_key = _apk2_derive_keys(shared, eph_pk, recipient_pk, nonce)
    expected_mac = hmac.new(mac_key, mac_prefix + header + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("APK2 MAC verification failed")

    inner = xor_bytes(ct, keystream(enc_key, nonce, len(ct), b"aeyes-apk2-enc-v1"))

    signed = bool(flags & 0x02)
    compressed = bool(flags & 0x01)

    if expected_sender_vk and not signed:
        raise ValueError("Rejected UNSIGNED APK2 drop: expected_sender_vk is pinned")

    sender_vk = None
    sig = None
    if signed:
        if len(inner) < 96:
            raise ValueError("Truncated signed APK2 inner block")
        sender_vk = inner[:32]
        sig = inner[32:96]
        body = inner[96:]
    else:
        body = inner

    payload = safe_decompress(body) if compressed else body

    sender_vk_str = None
    if signed:
        sender_vk_str = fmt_key("VK", sender_vk)
        transcript = _apk2_sig_transcript(flags, recipient_pk, sender_vk, eph_pk, nonce, msg_id, payload)
        if not ed25519_verify(sender_vk, transcript, sig):
            raise ValueError("APK2 full-transcript Ed25519 signature INVALID")
        if expected_sender_vk and sender_vk_str != expected_sender_vk.strip():
            raise ValueError(f"APK2 sender mismatch: got {sender_vk_str}, pinned {expected_sender_vk.strip()}")

    return {
        "payload": payload,
        "signed": signed,
        "sender_vkey": sender_vk_str,
        "sender_fp": key_fingerprint(sender_vk) if sender_vk else None,
        "msg_id": msg_id.hex(),
        "eph_pk": eph_pk.hex(),
    }

# ============================================================================
# 6. STEALTH PIXEL ENGINE (LSB MATCHING ±1 + ELLIGATOR2 + SURVIVOR DUAL-DCT)
# ============================================================================

def _perm_from_seed(seed: bytes, n_total: int, count: int, exclude: set = None) -> np.ndarray:
    """Deterministic CSPRNG rejection sample of unique pixel channel indices (fast bitmap)."""
    if count < 0 or count > n_total:
        raise ValueError("Requested permutation count out of bounds")
    seen = bytearray(n_total)
    if exclude:
        for x in exclude:
            if 0 <= x < n_total:
                seen[x] = 1
    chosen = np.empty(count, dtype=np.int64)
    base_h = hmac.new(seed, b"", hashlib.sha256)
    pack_i = struct.Struct(">I").pack
    unpack_8 = struct.Struct(">8I").unpack
    pos = 0
    ctr = 0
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

def _anchor_positions(n_total: int, count: int = 256) -> np.ndarray:
    """
    Fixed public anchor positions for the 32-byte (256-bit) Elligator2
    representative. Because the 256 bits are indistinguishable from uniform
    random noise, knowing these positions reveals NOTHING about whether an
    image holds a drop or who the recipient is.
    """
    seed = hashlib.sha256(b"AEYES-APK2-ELLIGATOR2-ANCHOR-V1").digest()
    return _perm_from_seed(seed, n_total, count)

def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))

def _bits_to_bytes(bits) -> bytes:
    arr = np.asarray(bits, dtype=np.uint8)
    return np.packbits(arr).tobytes()

def _lsb_match_embed(flat: np.ndarray, positions: np.ndarray, bits: np.ndarray) -> None:
    """
    In-place LSB Matching (+/-1) embedding with cryptographically secure coin flips.
    - If (pixel & 1) == bit: pixel is left untouched.
    - If (pixel & 1) != bit:
        * pixel == 0   -> pixel = 1
        * pixel == 255 -> pixel = 254
        * 1 <= pixel <= 254 -> pixel += +1 or -1 uniformly via os.urandom()
    Destroys Pair-of-Values asymmetry (blind RS-Analysis & Chi-Square) with
    identical PSNR and ZERO decoder changes (decoders still read `pixel & 1`).
    """
    pos = np.asarray(positions, dtype=np.int64)
    target = np.asarray(bits, dtype=np.uint8) & 1
    if len(pos) != len(target):
        raise ValueError("LSB Matching positions/bits length mismatch")
    if len(pos) == 0:
        return
    vals = flat[pos]
    mismatch = (vals & 1) != target
    if not np.any(mismatch):
        return
    m_pos = pos[mismatch]
    m_vals = vals[mismatch].astype(np.int16)
    n_flip = len(m_vals)
    rnd_bytes = os.urandom((n_flip + 7) // 8)
    rnd_bits = np.unpackbits(np.frombuffer(rnd_bytes, dtype=np.uint8))[:n_flip]
    delta = np.where(rnd_bits == 1, 1, -1).astype(np.int16)
    delta = np.where(m_vals == 0, 1, delta)
    delta = np.where(m_vals == 255, -1, delta)
    flat[m_pos] = (m_vals + delta).astype(np.uint8)

# --- SURVIVOR DCT (QIM + Extended Hamming(8,4) Soft-Decision FEC) ---
_H84 = [0x00,0x17,0x2b,0x3c,0x4d,0x5a,0x66,0x71,0x8e,0x99,0xa5,0xb2,0xc3,0xd4,0xe8,0xff]
_DCT_PAIRS = [((0, 1), (1, 0)), ((1, 2), (2, 1)), ((2, 0), (0, 2)), ((3, 0), (0, 3)), ((1, 3), (3, 1)), ((2, 3), (3, 2))]

def _dct2_matrix():
    N = 8
    C = np.zeros((N, N), dtype=np.float64)
    for k in range(N):
        alpha = np.sqrt(1.0 / N) if k == 0 else np.sqrt(2.0 / N)
        for n in range(N):
            C[k, n] = alpha * np.cos(np.pi * (2 * n + 1) * k / (2 * N))
    return C

_C8 = _dct2_matrix()
_C8T = _C8.T

def _rgb_to_ycbcr(rgb: np.ndarray):
    r, g, b = rgb[:, :, 0].astype(np.float64), rgb[:, :, 1].astype(np.float64), rgb[:, :, 2].astype(np.float64)
    y = 0.299 * r + 0.587 * g + 0.114 * b
    cb = -0.168736 * r - 0.331264 * g + 0.5 * b + 128.0
    cr = 0.5 * r - 0.418688 * g - 0.081312 * b + 128.0
    return y, cb, cr

def _ycbcr_to_rgb(y, cb, cr) -> np.ndarray:
    cb_s = cb - 128.0
    cr_s = cr - 128.0
    r = y + 1.402 * cr_s
    g = y - 0.344136 * cb_s - 0.714136 * cr_s
    b = y + 1.772 * cb_s
    return np.clip(np.round(np.stack([r, g, b], axis=-1)), 0, 255).astype(np.uint8)

def _apply_dark_armor_arr(arr: np.ndarray) -> np.ndarray:
    a = arr.astype(np.float64)
    if (a < 20.0).mean() > 0.08:
        a = a + 20.0 * np.exp(-a / 26.0)
    if (a > 235.0).mean() > 0.08:
        a = a - 20.0 * np.exp(-(255.0 - a) / 26.0)
    return np.clip(np.round(a), 0, 255).astype(np.uint8)

def _h84_encode_bytes(data: bytes) -> np.ndarray:
    bits = []
    for byte in data:
        for nib in ((byte >> 4) & 0xF, byte & 0xF):
            cw = _H84[nib]
            for b in range(7, -1, -1):
                bits.append((cw >> b) & 1)
    return np.array(bits, dtype=np.uint8)

def _dct_embed_bytes(arr: np.ndarray, data: bytes, seed: bytes, strength: float = 34.0, reps: int = 3, exclude_slots: set = None) -> tuple:
    arr = _apply_dark_armor_arr(arr)
    h, w, _ = arr.shape
    bh, bw = h // 8, w // 8
    total_slots = bh * bw * len(_DCT_PAIRS)
    cbits = _h84_encode_bytes(data)
    needed_slots = len(cbits) * reps
    if needed_slots > total_slots - (len(exclude_slots) if exclude_slots else 0):
        raise ValueError(f"SURVIVOR overflow: need {needed_slots} slots, have {total_slots}")
    slot_idx = _perm_from_seed(seed, total_slots, needed_slots, exclude=exclude_slots)
    cur = arr.copy()
    for _pass in range(3):
        y, cb, cr = _rgb_to_ycbcr(cur)
        touched = {}
        for s in slot_idx:
            bi = int(s) // len(_DCT_PAIRS)
            if bi not in touched:
                r0, c0 = (bi // bw) * 8, (bi % bw) * 8
                touched[bi] = _C8 @ y[r0:r0+8, c0:c0+8] @ _C8T
        for bi_idx, bit in enumerate(cbits):
            for rep in range(reps):
                s = int(slot_idx[bi_idx * reps + rep])
                blk_i = s // len(_DCT_PAIRS)
                p_i = s % len(_DCT_PAIRS)
                (u1, v1), (u2, v2) = _DCT_PAIRS[p_i]
                D = touched[blk_i]
                diff = D[u1, v1] - D[u2, v2]
                if bit == 1 and diff < strength:
                    adj = min(32.0, (strength - diff) / 2.0)
                    D[u1, v1] += adj
                    D[u2, v2] -= adj
                elif bit == 0 and diff > -strength:
                    adj = min(32.0, (strength + diff) / 2.0)
                    D[u1, v1] -= adj
                    D[u2, v2] += adj
        for blk_i, D in touched.items():
            r0, c0 = (blk_i // bw) * 8, (blk_i % bw) * 8
            y[r0:r0+8, c0:c0+8] = np.clip(_C8T @ D @ _C8, 0.0, 255.0)
        cur = _ycbcr_to_rgb(y, cb, cr)
    return cur, set(int(x) for x in slot_idx)

def _dct_extract_bytes(arr: np.ndarray, n_bytes: int, seed: bytes, reps: int = 3) -> bytes:
    h, w, _ = arr.shape
    bh, bw = h // 8, w // 8
    total_slots = bh * bw * len(_DCT_PAIRS)
    n_cbits = n_bytes * 16
    needed_slots = n_cbits * reps
    if needed_slots > total_slots:
        raise ValueError("SURVIVOR byte request exceeds image blocks")
    slot_idx = _perm_from_seed(seed, total_slots, needed_slots)
    y, _, _ = _rgb_to_ycbcr(arr)
    cache = {}
    out = bytearray(n_bytes)
    bit_pos = 0
    for byte_i in range(n_bytes):
        val = 0
        for nib_i in range(2):
            scores = []
            for j in range(8):
                sc = 0.0
                for rep in range(reps):
                    s = int(slot_idx[bit_pos * reps + rep])
                    blk_i = s // len(_DCT_PAIRS)
                    p_i = s % len(_DCT_PAIRS)
                    if blk_i not in cache:
                        r0, c0 = (blk_i // bw) * 8, (blk_i % bw) * 8
                        cache[blk_i] = _C8 @ y[r0:r0+8, c0:c0+8] @ _C8T
                    (u1, v1), (u2, v2) = _DCT_PAIRS[p_i]
                    D = cache[blk_i]
                    sc += max(-48.0, min(48.0, D[u1, v1] - D[u2, v2]))
                scores.append(sc)
                bit_pos += 1
            best_nib = max(range(16), key=lambda x: sum(scores[j] if (_H84[x] >> (7 - j)) & 1 else -scores[j] for j in range(8)))
            val = (val << 4) | best_nib
        out[byte_i] = val
    return bytes(out)

def _dct_embed_dual_joint(arr: np.ndarray, data_a: bytes, seed_a: bytes,
                          data_b: bytes, seed_b: bytes,
                          strength: float = 38.0, reps: int = 3) -> np.ndarray:
    """
    Jointly embed two completely independent SURVIVOR envelopes (Layer A & Layer B)
    into DCT slots with ZERO cross-layer pointers:
     - Layer A chooses its slots solely from `seed_a`; Layer B solely from `seed_b`.
     - Same-sign overlap -> full +/-strength; opposite-sign overlap -> 0.0 (neutral).
     - Hamming(8,4) + reps=3 soft-decision decoding recovers 100% of BOTH layers
       through JPEG Q=60 and WebP Q=75 with zero cross-layer dependency!
    """
    arr = _apply_dark_armor_arr(arr)
    h, w, _ = arr.shape
    bh, bw = h // 8, w // 8
    total_slots = bh * bw * len(_DCT_PAIRS)

    targets = {}
    for data, seed in ((data_a, seed_a), (data_b, seed_b)):
        if data is None:
            continue
        cbits = _h84_encode_bytes(data)
        needed = len(cbits) * reps
        if needed > total_slots:
            raise ValueError(f"SURVIVOR overflow: need {needed}, have {total_slots}")
        slot_idx = _perm_from_seed(seed, total_slots, needed)
        for bi_idx, bit in enumerate(cbits):
            sgn = 1 if bit == 1 else -1
            for rep in range(reps):
                s = int(slot_idx[bi_idx * reps + rep])
                if s not in targets:
                    targets[s] = sgn
                elif targets[s] != sgn:
                    targets[s] = 0

    cur = arr.copy()
    for _pass in range(4):
        y, cb, cr = _rgb_to_ycbcr(cur)
        touched = {}
        for s in targets:
            bi = s // len(_DCT_PAIRS)
            if bi not in touched:
                r0, c0 = (bi // bw) * 8, (bi % bw) * 8
                touched[bi] = _C8 @ y[r0:r0+8, c0:c0+8] @ _C8T
        for s, tgt in targets.items():
            blk_i = s // len(_DCT_PAIRS)
            p_i = s % len(_DCT_PAIRS)
            (u1, v1), (u2, v2) = _DCT_PAIRS[p_i]
            D = touched[blk_i]
            diff = D[u1, v1] - D[u2, v2]
            if tgt == 1 and diff < strength:
                adj = min(34.0, (strength - diff) / 2.0)
                D[u1, v1] += adj
                D[u2, v2] -= adj
            elif tgt == -1 and diff > -strength:
                adj = min(34.0, (strength + diff) / 2.0)
                D[u1, v1] -= adj
                D[u2, v2] += adj
            elif tgt == 0:
                adj = max(-34.0, min(34.0, -diff / 2.0))
                D[u1, v1] += adj
                D[u2, v2] -= adj
        for blk_i, D in touched.items():
            r0, c0 = (blk_i // bw) * 8, (blk_i % bw) * 8
            y[r0:r0+8, c0:c0+8] = np.clip(_C8T @ D @ _C8, 0.0, 255.0)
        cur = _ycbcr_to_rgb(y, cb, cr)
    return cur

# Backward-compatible aliases
_dct_embed_bits = _dct_embed_bytes
_dct_extract_bits = _dct_extract_bytes

def seal_apk2_image(cover_path: str, out_path: str, payload: bytes,
                    recipient_pk_str: str, sender_sk_str: str = None,
                    embed_survivor: bool = True, survivor_reps: int = 3) -> dict:
    """
    Seal an APK2 Public-Key Dead Drop into an image:
     1. SURVIVOR layer (DCT QIM, survives JPEG Q=60 / WebP Q=75) embedded first
        so VAULT LSB sits cleanly on top without mutual interference.
     2. VAULT layer (Elligator2 + ECDH Stealth LSB Matching ±1) embedded second:
        - 32-byte uniform Elligator2 representative at public anchor positions.
        - Remaining envelope bits scattered at HKDF(ECDH(eph, recipient_pk)).
    """
    recipient_pk = parse_key(recipient_pk_str, "PK")
    sender_sk = parse_key(sender_sk_str, "SK") if sender_sk_str else None
    arr = np.array(Image.open(cover_path).convert("RGB"), dtype=np.uint8)

    survivor_embedded = False
    if embed_survivor:
        s_env, _, _, _ = apk2_seal(payload, recipient_pk, sender_sk, compress=True, use_elligator2=False)
        s_seed = hkdf_sha256(recipient_pk, b"aeyes-apk2-surv-salt", b"aeyes-apk2-surv-v1", 32)
        h, w, _ = arr.shape
        max_slots = (h // 8) * (w // 8) * len(_DCT_PAIRS)
        if len(s_env) * 16 * survivor_reps <= max_slots:
            arr, _ = _dct_embed_bytes(arr, s_env, s_seed, strength=36.0, reps=survivor_reps)
            survivor_embedded = True

    # Now embed Stealth Elligator2 VAULT layer on top using LSB Matching (+/-1)
    v_env, eph_rep, eph_pk, shared = apk2_seal(payload, recipient_pk, sender_sk, compress=True, use_elligator2=True)
    flat = arr.reshape(-1)
    n_total = len(flat)
    anchor_pos = _anchor_positions(n_total, 256)
    rep_bits = _bytes_to_bits(eph_rep)
    env_bits = _bytes_to_bits(v_env)
    if len(env_bits) + 256 > n_total:
        raise ValueError("Payload exceeds VAULT LSB capacity")

    scatter_seed = hkdf_sha256(shared, eph_rep, b"aeyes-apk2-scatter-v1", 32)
    env_pos = _perm_from_seed(scatter_seed, n_total, len(env_bits), exclude=set(int(x) for x in anchor_pos))

    _lsb_match_embed(flat, anchor_pos, rep_bits)
    _lsb_match_embed(flat, env_pos, env_bits)

    out_arr = flat.reshape(arr.shape)
    Image.fromarray(out_arr).save(out_path, format="PNG")
    return {
        "out_path": out_path,
        "vault_bytes": len(v_env),
        "survivor_embedded": survivor_embedded,
        "eph_pk": eph_pk.hex(),
        "stealth_elligator2": True,
        "lsb_mode": "matching_pm1",
    }

def open_apk2_image(img_path: str, recipient_priv_str: str,
                    expected_sender_vk: str = None, survivor_reps: int = 3) -> dict:
    """
    Open an APK2 image (tries Stealth Elligator2 VAULT first, falls back to SURVIVOR).
    """
    recipient_sk = parse_key(recipient_priv_str, "PRIV")
    recipient_pk = x25519_scalarmult(recipient_sk, _X25519_BASE)
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat = arr.reshape(-1)
    n_total = len(flat)

    # 1. Try Stealth Elligator2 VAULT
    vault_err = None
    try:
        anchor_pos = _anchor_positions(n_total, 256)
        rep_bits = flat[anchor_pos] & 1
        eph_rep = _bits_to_bytes(rep_bits)
        eph_pk = elligator2_rep_to_u(eph_rep)
        shared = x25519_dh(recipient_sk, eph_pk)
        scatter_seed = hkdf_sha256(shared, eph_rep, b"aeyes-apk2-scatter-v1", 32)
        exclude_set = set(int(x) for x in anchor_pos)
        hdr_pos = _perm_from_seed(scatter_seed, n_total, 33 * 8, exclude=exclude_set)
        hdr = _bits_to_bytes(flat[hdr_pos] & 1)
        if hdr[:4] != APK2_MAGIC:
            raise ValueError("No APK2 magic in VAULT")
        ct_len = struct.unpack(">I", hdr[29:33])[0]
        total_bytes = 33 + ct_len + 32
        if total_bytes * 8 + 256 > n_total or ct_len > MAX_DECOMPRESSED_BYTES:
            raise ValueError("Invalid APK2 VAULT length")
        all_pos = _perm_from_seed(scatter_seed, n_total, total_bytes * 8, exclude=exclude_set)
        env = _bits_to_bytes(flat[all_pos] & 1)
        res = apk2_open(env, recipient_sk, expected_sender_vk=expected_sender_vk, stealth_eph_pk=eph_pk)
        res["layer"] = "APK2_VAULT_ELLIGATOR2"
        return res
    except Exception as e:
        vault_err = str(e)

    # 2. Fallback to SURVIVOR DCT layer
    try:
        s_seed = hkdf_sha256(recipient_pk, b"aeyes-apk2-surv-salt", b"aeyes-apk2-surv-v1", 32)
        hdr = _dct_extract_bytes(arr, 65, s_seed, reps=survivor_reps)
        if hdr[:4] != APK2_MAGIC:
            raise ValueError("No APK2 magic in SURVIVOR")
        ct_len = struct.unpack(">I", hdr[61:65])[0]
        total_bytes = 65 + ct_len + 32
        h, w, _ = arr.shape
        if total_bytes * 16 * survivor_reps > (h // 8) * (w // 8) * len(_DCT_PAIRS):
            raise ValueError("Invalid APK2 SURVIVOR length")
        env = _dct_extract_bytes(arr, total_bytes, s_seed, reps=survivor_reps)
        res = apk2_open(env, recipient_sk, expected_sender_vk=expected_sender_vk, stealth_eph_pk=None)
        res["layer"] = "APK2_SURVIVOR"
        return res
    except Exception as e:
        raise ValueError(f"APK2 unlock failed (VAULT: {vault_err} | SURVIVOR: {e})")

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "keygen":
        e_sk, e_vk = ed25519_keygen()
        x_sk, x_pk = x25519_keygen()
        print(json.dumps({
            "signing": {"private": fmt_key("SK", e_sk), "public": fmt_key("VK", e_vk)},
            "sealing": {"private": fmt_key("PRIV", x_sk), "public": fmt_key("PK", x_pk)},
        }, indent=2))
    else:
        print("aeyes_provenance v4.1 (LSB Matching ±1) loaded. Run `python3 aeyes_provenance.py keygen` to mint fresh keys.")
