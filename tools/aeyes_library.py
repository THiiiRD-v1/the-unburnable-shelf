#!/usr/bin/env python3
"""
/eɪ/eyes/∃! — The Unburnable Shelf v1.0 (Hardened ALB2 + ASH2 / ASH1 · LSB Matching ±1)
=======================================================================================
Security & Stealth Hardening:
 - ZERO `assert` statements (100% immune to `python -O`).
 - CSPRNG LSB Matching (±1) pixel embedding via `_lsb_match_embed` (eliminates
   Pair-of-Values asymmetry against blind Fridrich-Goljan-Du RS-Analysis & Chi-Square).
 - Strictly enforces `1 <= x <= n` and `2 <= m <= n` on ALL Shamir shares
   (blocks `x=0, m=1` forged-plate takeover exploits).
 - Groups shares strictly by `(drop_id, m, n, share_len)` and evaluates all
   C(k, m) combinations so one poisoned plate never blocks recovery of valid plates.
 - Signed Publisher Manifest (`ALB2`) + Per-Plate Ed25519 Share Signatures (`ASH2`).
 - Supports BOTH Single-Plate Book Minting (`mint_single_plate_book`) AND M-of-N
   Gallery Minting (`mint_shelf_gallery`) with clean auto-upscaling.
 - Built-in Project Gutenberg header/footer cleaner (`strip_gutenberg_boilerplate`).
"""

import argparse, hashlib, hmac, itertools, json, math, os, re, struct, sys, zlib
import numpy as np
from PIL import Image
from aeyes_provenance import (
    hkdf_sha256, safe_decompress, keystream, xor_bytes,
    _perm_from_seed, _bytes_to_bits, _bits_to_bytes, _lsb_match_embed,
    ed25519_pubkey, ed25519_sign, ed25519_verify,
    fmt_key, parse_key, canonical_json, sanitize_terminal_text,
    MAX_DECOMPRESSED_BYTES,
)

AE1_MAGIC = b"AE1!"
ASH1_MAGIC = b"ASH1"
ASH2_MAGIC = b"ASH2"
ALB2_MAGIC = b"ALB2"
PBKDF2_ITERS = 100_000
AE1_SALT = b"aeyes-ae1-v41-salt"


# ============================================================================
# 1. GF(256) ARITHMETIC (AES POLYNOMIAL 0x11B) — SHAMIR SECRET SHARING
# ============================================================================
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


def shamir_split(secret: bytes, m: int, n: int):
    if not (2 <= m <= n <= 255):
        raise ValueError(f"Invalid Shamir threshold: require 2 <= m <= n <= 255, got {m}-of-{n}")
    L = len(secret)
    coeffs = [np.frombuffer(secret, dtype=np.uint8)]
    for _ in range(m - 1):
        coeffs.append(np.frombuffer(os.urandom(L), dtype=np.uint8))
    mul_lut = _GF_MUL_LUT
    shares = []
    for x in range(1, n + 1):
        y = np.zeros(L, dtype=np.uint8)
        for deg in range(m - 1, -1, -1):
            y = mul_lut[x, y] ^ coeffs[deg]
        shares.append((x, y.tobytes()))
    return shares


def shamir_combine(shares):
    """Lagrange interpolation at x=0 over GF(256). Expects [(x, bytes), ...] with 1 <= x <= 255."""
    if len(shares) < 2:
        raise ValueError("Shamir recovery requires at least 2 shares")
    xs = [s[0] for s in shares]
    if any(x < 1 or x > 255 for x in xs):
        raise ValueError("Rejected illegal Shamir coordinate (must satisfy 1 <= x <= 255)")
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate Shamir x-coordinates")
    L = len(shares[0][1])
    if any(len(s[1]) != L for s in shares):
        raise ValueError("Mismatched share lengths")
    weights = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = _gf_mul(num, xj)
            den = _gf_mul(den, xi ^ xj)
        weights.append(_gf_div(num, den))
    mul_lut = _GF_MUL_LUT
    out = np.zeros(L, dtype=np.uint8)
    for (x, sb), w in zip(shares, weights):
        arr = np.frombuffer(sb, dtype=np.uint8)
        out ^= mul_lut[w, arr]
    return out.tobytes()


# ============================================================================
# 2. AE1! VAULT LAYER (SINGLE-IMAGE & SHELF PLATE CONTAINER · LSB MATCHING ±1)
# ============================================================================
def _ae1_keys(passphrase: str):
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), AE1_SALT, PBKDF2_ITERS, dklen=32)
    pos_key = hkdf_sha256(mk, b"aeyes-v41", b"ae1-pos", 32)
    enc_key = hkdf_sha256(mk, b"aeyes-v41", b"ae1-enc", 32)
    mac_key = hkdf_sha256(mk, b"aeyes-v41", b"ae1-mac", 32)
    return pos_key, enc_key, mac_key


def ae1_pack(payload: bytes, passphrase: str = "", compress: bool = True) -> bytes:
    _, enc_key, mac_key = _ae1_keys(passphrase)
    nonce = os.urandom(16)
    flags = 0
    body = payload
    if compress:
        c = zlib.compress(payload, 9)
        if len(c) < len(payload):
            body = c
            flags |= 0x01
    ct = xor_bytes(body, keystream(enc_key, nonce, len(body), b"aeyes-ctr-v41"))
    header = AE1_MAGIC + bytes([flags]) + nonce + struct.pack(">I", len(ct))
    mac = hmac.new(mac_key, b"AE1-MAC|" + header + ct, hashlib.sha256).digest()
    return header + ct + mac


def ae1_unpack(env: bytes, passphrase: str = "") -> bytes:
    if len(env) < 25 + 32 or env[:4] != AE1_MAGIC:
        raise ValueError("Invalid AE1! envelope")
    _, enc_key, mac_key = _ae1_keys(passphrase)
    flags = env[4]
    nonce = env[5:21]
    ct_len = struct.unpack(">I", env[21:25])[0]
    header = env[:25]
    ct = env[25:25 + ct_len]
    mac = env[25 + ct_len:25 + ct_len + 32]
    if len(ct) != ct_len or len(mac) != 32:
        raise ValueError("Malformed AE1! length")
    expected_mac = hmac.new(mac_key, b"AE1-MAC|" + header + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("AE1! MAC verification failed")
    body = xor_bytes(ct, keystream(enc_key, nonce, len(ct), b"aeyes-ctr-v41"))
    return safe_decompress(body) if (flags & 0x01) else body


def embed_ae1_png(cover_path: str, out_path: str, payload: bytes, passphrase: str = "",
                  compress: bool = True, auto_upscale: bool = True) -> dict:
    img = Image.open(cover_path).convert("RGB")
    env = ae1_pack(payload, passphrase, compress=compress)
    env_bits = _bytes_to_bits(env)
    w, h = img.size
    cap_bits = w * h * 3
    if len(env_bits) > cap_bits:
        if not auto_upscale:
            raise ValueError(f"Payload ({len(env)} B) exceeds {w}x{h} capacity ({cap_bits // 8} B)")
        needed_px = math.ceil((len(env_bits) / 0.75) / 3.0)
        side = max(w, h)
        while side * side < needed_px:
            side += 512
        img = img.resize((side, side), Image.Resampling.LANCZOS)
        w, h = img.size

    arr = np.array(img, dtype=np.uint8)
    orig = arr.copy()
    flat = arr.reshape(-1)
    pos_key, _, _ = _ae1_keys(passphrase)
    pos = _perm_from_seed(pos_key, len(flat), len(env_bits))
    _lsb_match_embed(flat, pos, env_bits)
    out_arr = flat.reshape(arr.shape)
    mse = float(np.mean((orig.astype(np.float64) - out_arr.astype(np.float64)) ** 2))
    psnr = 99.0 if mse == 0 else 10.0 * math.log10((255.0 ** 2) / mse)
    Image.fromarray(out_arr).save(out_path, format="PNG")
    with open(out_path, "rb") as fh:
        file_sha256 = hashlib.sha256(fh.read()).hexdigest()
    return {
        "out_path": out_path,
        "dimensions": f"{w}x{h}",
        "envelope_bytes": len(env),
        "capacity_bytes": (w * h * 3) // 8,
        "fill_pct": round(100.0 * len(env_bits) / (w * h * 3), 2),
        "psnr_db": round(psnr, 2),
        "png_sha256": file_sha256,
        "lsb_mode": "matching_pm1",
    }


def extract_ae1_png(img_path: str, passphrase: str = "") -> bytes:
    arr = np.array(Image.open(img_path).convert("RGB"), dtype=np.uint8)
    flat = arr.reshape(-1)
    n_total = len(flat)
    pos_key, _, _ = _ae1_keys(passphrase)
    hdr_pos = _perm_from_seed(pos_key, n_total, 25 * 8)
    hdr = _bits_to_bytes(flat[hdr_pos] & 1)
    if hdr[:4] != AE1_MAGIC:
        raise ValueError("No AE1! header found")
    ct_len = struct.unpack(">I", hdr[21:25])[0]
    total_bytes = 25 + ct_len + 32
    if total_bytes * 8 > n_total or ct_len > MAX_DECOMPRESSED_BYTES:
        raise ValueError("Invalid AE1! payload length")
    all_pos = _perm_from_seed(pos_key, n_total, total_bytes * 8)
    env = _bits_to_bytes(flat[all_pos] & 1)
    return ae1_unpack(env, passphrase)


# ============================================================================
# 3. PROJECT GUTENBERG CLEANER (TRADEMARK-CLEAN PUBLIC-DOMAIN TEXT)
# ============================================================================
def strip_gutenberg_boilerplate(text: str) -> str:
    start_m = re.search(r"\*\*\*\s*START OF TH[EI]S? PROJECT GUTENBERG EBOOK.*?\*\*\*", text, re.IGNORECASE)
    if start_m:
        text = text[start_m.end():]
    end_m = re.search(r"\*\*\*\s*END OF TH[EI]S? PROJECT GUTENBERG EBOOK.*?\*\*\*", text, re.IGNORECASE)
    if end_m:
        text = text[:end_m.start()]
    return text.strip() + "\n"


# ============================================================================
# 4. ALB2 BOOK ENVELOPE + ASH2 SIGNED SHAMIR PLATES
# ============================================================================
def _alb2_manifest_bytes(meta: dict) -> bytes:
    signed_fields = {
        "title": meta["title"],
        "author": meta["author"],
        "year": meta["year"],
        "filename": meta["filename"],
        "mime": meta["mime"],
        "size": meta["size"],
        "sha256": meta["sha256"],
        "mode": meta["mode"],
        "drop_id": meta["drop_id"],
        "m": meta["m"],
        "n": meta["n"],
    }
    return b"ALB2-MANIFEST-V1|" + canonical_json(signed_fields)


def _ash2_share_sig_msg(drop_id: bytes, m: int, n: int, x: int, share_bytes: bytes) -> bytes:
    return (
        b"ASH2-SHARE-V1|"
        + drop_id
        + bytes([m, n, x])
        + struct.pack(">I", len(share_bytes))
        + hashlib.sha256(share_bytes).digest()
    )


def pack_alb2_book(
    book_bytes: bytes,
    title: str,
    author: str,
    year: int,
    filename: str,
    mode: str,
    drop_id_hex: str,
    m: int,
    n: int,
    publisher_sk_str: str = None,
    mime: str = "text/plain; charset=utf-8",
) -> bytes:
    meta = {
        "schema": "ALB2",
        "title": title,
        "author": author,
        "year": year,
        "filename": filename,
        "mime": mime,
        "size": len(book_bytes),
        "sha256": hashlib.sha256(book_bytes).hexdigest(),
        "mode": mode,
        "drop_id": drop_id_hex,
        "m": m,
        "n": n,
    }
    if publisher_sk_str:
        sk = parse_key(publisher_sk_str, "SK")
        vk = ed25519_pubkey(sk)
        meta["publisher_vkey"] = fmt_key("VK", vk)
        meta["publisher_sig"] = ed25519_sign(sk, _alb2_manifest_bytes(meta)).hex()
    meta_bytes = canonical_json(meta)
    return ALB2_MAGIC + struct.pack(">I", len(meta_bytes)) + meta_bytes + book_bytes


def unpack_alb2_book(raw: bytes, trusted_vkey: str = None, expected_drop_id: str = None,
                     expected_m: int = None, expected_n: int = None) -> dict:
    if len(raw) < 8 or raw[:4] != ALB2_MAGIC:
        raise ValueError("Invalid ALB2 magic")
    meta_len = struct.unpack(">I", raw[4:8])[0]
    if meta_len > 256 * 1024 or 8 + meta_len > len(raw):
        raise ValueError("Malformed ALB2 metadata length")
    meta = json.loads(raw[8:8 + meta_len].decode("utf-8"))
    book_bytes = raw[8 + meta_len:]
    if len(book_bytes) != meta.get("size"):
        raise ValueError("ALB2 size mismatch")
    calc_sha = hashlib.sha256(book_bytes).hexdigest()
    if calc_sha != meta.get("sha256"):
        raise ValueError("ALB2 SHA-256 verification FAILED")
    if expected_drop_id is not None and meta.get("drop_id") != expected_drop_id:
        raise ValueError("ALB2 drop_id mismatch")
    if expected_m is not None and meta.get("m") != expected_m:
        raise ValueError("ALB2 threshold m mismatch")
    if expected_n is not None and meta.get("n") != expected_n:
        raise ValueError("ALB2 threshold n mismatch")

    pub_vk_str = meta.get("publisher_vkey")
    pub_sig_hex = meta.get("publisher_sig")
    sig_verified = False
    if pub_vk_str and pub_sig_hex:
        vk = parse_key(pub_vk_str, "VK")
        if not ed25519_verify(vk, _alb2_manifest_bytes(meta), bytes.fromhex(pub_sig_hex)):
            raise ValueError("ALB2 publisher Ed25519 signature INVALID")
        sig_verified = True
        if trusted_vkey and pub_vk_str != trusted_vkey.strip():
            raise ValueError(f"ALB2 publisher mismatch: got {pub_vk_str}, pinned {trusted_vkey.strip()}")
    elif trusted_vkey:
        raise ValueError("Rejected UNSIGNED ALB2 book: trusted_vkey is pinned")

    return {
        "meta": meta,
        "book_bytes": book_bytes,
        "sha256_ok": True,
        "publisher_verified": sig_verified,
        "publisher_vkey": pub_vk_str,
        "pinned_match": bool(trusted_vkey and sig_verified),
    }


def mint_single_plate_book(
    book_path: str,
    cover_path: str,
    out_path: str,
    title: str,
    author: str,
    year: int,
    passphrase: str = "",
    publisher_sk_str: str = None,
    strip_gutenberg: bool = False,
    auto_upscale: bool = True,
) -> dict:
    with open(book_path, "rb") as fh:
        raw = fh.read()
    if strip_gutenberg:
        raw = strip_gutenberg_boilerplate(raw.decode("utf-8", errors="replace")).encode("utf-8")
    drop_id_hex = os.urandom(8).hex()
    alb2 = pack_alb2_book(
        raw, title, author, year, os.path.basename(book_path),
        mode="single-plate", drop_id_hex=drop_id_hex, m=1, n=1,
        publisher_sk_str=publisher_sk_str,
    )
    res = embed_ae1_png(cover_path, out_path, alb2, passphrase=passphrase, compress=True, auto_upscale=auto_upscale)
    res["drop_id"] = drop_id_hex
    res["book_bytes"] = len(raw)
    res["book_sha256"] = hashlib.sha256(raw).hexdigest()
    res["signed"] = bool(publisher_sk_str)
    return res


def mint_shelf_gallery(
    book_path: str,
    cover_paths: list,
    out_dir: str,
    out_prefix: str,
    title: str,
    author: str,
    year: int,
    m: int = 2,
    passphrase: str = "",
    publisher_sk_str: str = None,
    strip_gutenberg: bool = False,
    auto_upscale: bool = True,
) -> dict:
    n = len(cover_paths)
    if not (2 <= m <= n <= 255):
        raise ValueError(f"Require 2 <= m <= n <= 255, got {m}-of-{n}")
    os.makedirs(out_dir, exist_ok=True)
    with open(book_path, "rb") as fh:
        raw = fh.read()
    if strip_gutenberg:
        raw = strip_gutenberg_boilerplate(raw.decode("utf-8", errors="replace")).encode("utf-8")

    drop_id = os.urandom(8)
    drop_id_hex = drop_id.hex()
    alb2 = pack_alb2_book(
        raw, title, author, year, os.path.basename(book_path),
        mode=f"{m}-of-{n}", drop_id_hex=drop_id_hex, m=m, n=n,
        publisher_sk_str=publisher_sk_str,
    )
    comp_alb2 = zlib.compress(alb2, 9)
    shares = shamir_split(comp_alb2, m, n)

    pub_sk = parse_key(publisher_sk_str, "SK") if publisher_sk_str else None
    pub_vk = ed25519_pubkey(pub_sk) if pub_sk else None

    plates = []
    for (x, sb), cover in zip(shares, cover_paths):
        if pub_sk is not None:
            sig = ed25519_sign(pub_sk, _ash2_share_sig_msg(drop_id, m, n, x, sb))
            plate_payload = (
                ASH2_MAGIC + drop_id + bytes([m, n, x])
                + struct.pack(">I", len(sb)) + pub_vk + sig + sb
            )
        else:
            plate_payload = ASH1_MAGIC + drop_id + bytes([m, n, x]) + struct.pack(">I", len(sb)) + sb
        out_path = os.path.join(out_dir, f"{out_prefix}_folio_{x}.png")
        info = embed_ae1_png(cover, out_path, plate_payload, passphrase=passphrase,
                             compress=False, auto_upscale=auto_upscale)
        info["x"] = x
        info["share_len"] = len(sb)
        info["signed_plate"] = pub_sk is not None
        plates.append(info)

    return {
        "title": title,
        "author": author,
        "year": year,
        "m": m,
        "n": n,
        "drop_id": drop_id_hex,
        "book_bytes": len(raw),
        "compressed_bytes": len(comp_alb2),
        "book_sha256": hashlib.sha256(raw).hexdigest(),
        "publisher_vkey": fmt_key("VK", pub_vk) if pub_vk else None,
        "plates": plates,
    }


def _parse_plate_payload(raw: bytes, trusted_vkey: str = None):
    if len(raw) >= 4 and raw[:4] == ALB2_MAGIC:
        return {"kind": "SINGLE_BOOK", "raw": raw}

    if len(raw) < 19:
        raise ValueError("Truncated plate header")
    magic = raw[:4]
    if magic not in (ASH1_MAGIC, ASH2_MAGIC):
        raise ValueError("Not an ASH1/ASH2 plate")

    drop_id = raw[4:12]
    m, n, x = raw[12], raw[13], raw[14]
    share_len = struct.unpack(">I", raw[15:19])[0]

    if not (2 <= m <= n <= 255):
        raise ValueError(f"Rejected illegal threshold {m}-of-{n} (must satisfy 2 <= m <= n)")
    if not (1 <= x <= n):
        raise ValueError(f"Rejected illegal Shamir x={x} (must satisfy 1 <= x <= {n})")

    if magic == ASH2_MAGIC:
        if len(raw) != 19 + 32 + 64 + share_len:
            raise ValueError("Malformed ASH2 plate length")
        pub_vk = raw[19:51]
        sig = raw[51:115]
        sb = raw[115:]
        pub_vk_str = fmt_key("VK", pub_vk)
        if not ed25519_verify(pub_vk, _ash2_share_sig_msg(drop_id, m, n, x, sb), sig):
            raise ValueError(f"ASH2 plate x={x} Ed25519 signature INVALID")
        if trusted_vkey and pub_vk_str != trusted_vkey.strip():
            raise ValueError(f"ASH2 plate x={x} publisher mismatch ({pub_vk_str} != pinned)")
        return {
            "kind": "SHAMIR_SHARE",
            "drop_id": drop_id.hex(),
            "m": m,
            "n": n,
            "x": x,
            "share_len": share_len,
            "share_bytes": sb,
            "signed": True,
            "publisher_vkey": pub_vk_str,
        }
    else:
        if trusted_vkey:
            raise ValueError(f"Rejected UNSIGNED ASH1 plate x={x}: trusted_vkey is pinned")
        if len(raw) != 19 + share_len:
            raise ValueError("Malformed ASH1 plate length")
        sb = raw[19:]
        return {
            "kind": "SHAMIR_SHARE",
            "drop_id": drop_id.hex(),
            "m": m,
            "n": n,
            "x": x,
            "share_len": share_len,
            "share_bytes": sb,
            "signed": False,
            "publisher_vkey": None,
        }


def unlock_shelf_plates(img_paths: list, passphrase: str = "", trusted_vkey: str = None) -> dict:
    rejected = []
    valid_shares = []

    for p in img_paths:
        try:
            raw = extract_ae1_png(p, passphrase=passphrase)
            parsed = _parse_plate_payload(raw, trusted_vkey=trusted_vkey)
            if parsed["kind"] == "SINGLE_BOOK":
                book = unpack_alb2_book(parsed["raw"], trusted_vkey=trusted_vkey)
                book["source_plates"] = [p]
                book["rejected_plates"] = rejected
                book["status"] = "UNLOCKED_SINGLE_PLATE"
                return book
            parsed["path"] = p
            valid_shares.append(parsed)
        except Exception as e:
            rejected.append({"path": p, "reason": str(e)})

    groups = {}
    for s in valid_shares:
        key = (s["drop_id"], s["m"], s["n"], s["share_len"])
        groups.setdefault(key, []).append(s)

    for (drop_id_hex, m, n, share_len), slist in groups.items():
        if len(slist) < m:
            continue
        for combo in itertools.combinations(slist, m):
            xs = [c["x"] for c in combo]
            if len(set(xs)) != m:
                continue
            try:
                rec_comp = shamir_combine([(c["x"], c["share_bytes"]) for c in combo])
                rec_alb2 = safe_decompress(rec_comp)
                book = unpack_alb2_book(
                    rec_alb2,
                    trusted_vkey=trusted_vkey,
                    expected_drop_id=drop_id_hex,
                    expected_m=m,
                    expected_n=n,
                )
                book["source_plates"] = [c["path"] for c in combo]
                book["used_xs"] = xs
                book["rejected_plates"] = rejected
                book["status"] = "UNLOCKED_SHELF"
                return book
            except Exception:
                continue

    best_group = None
    for (drop_id_hex, m, n, share_len), slist in groups.items():
        uniq_x = len(set(c["x"] for c in slist))
        if best_group is None or uniq_x > best_group["have"]:
            best_group = {
                "drop_id": drop_id_hex,
                "have": uniq_x,
                "need": m,
                "total_n": n,
                "share_len": share_len,
            }
    return {
        "status": "LOCKED",
        "message": (
            f"LOCKED ({best_group['have']} of {best_group['need']} valid plates for drop {best_group['drop_id']}; "
            f"0 content bits leaked — header metadata shows drop_id, share_len, and {best_group['need']}-of-{best_group['total_n']})"
            if best_group else
            "LOCKED (0 valid plates found)"
        ),
        "group": best_group,
        "rejected_plates": rejected,
    }
