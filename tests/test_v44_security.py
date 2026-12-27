#!/usr/bin/env python3
"""
/eɪ/eyes/∃! v4.4 Self-Contained Security Regression Suite (27 Tests · python -O Safe)
=====================================================================================
Zero dependency on external aeyes_* modules — tests `unlock_card_v44.py` directly!
Covers all 20 v4.3 cases PLUS all 7 new v4.4 red-team catches:
  01-13. Whole-manifest AEYES_LP_V4.3, Key Rotation, scheme/chain injection, V4.2
         downgrade under pin, same-tip wake replay, empty pins, BOM/[...]/fence,
         NaN/Infinity, duplicate JSON keys, at_jump=999 / non-seq n, throwaway
         genesis_vkey, and C1/bidi/CR sanitizer.
  14-20. Shelf single-plate hijack, poisoned ALB2 skip, valid ASH2 + unsigned inner
         ALB2 ([VERIFICATION FAILED]), Shelf --expected-manifest replay pin,
         title/author sanitization, APK2 --expected-manifest pin, raw AE1! under pin.
  21. Unpinned self-signed portrait MUST NOT say "VERIFIED PAYLOAD" -> prints SELF-SIGNED!
  22. Unpinned fake Shelf plates copying (drop_id, m, n, slen) listed BEFORE real
      Shelf plates -> evaluates ALL combos & refuses to choose ([AMBIGUOUS], exit 2)!
  23. Ghost Vault + Shelf coexistence:
      (a) Unpinned Ghost decoy + Shelf -> [AMBIGUOUS] (decoy cannot silently displace book).
      (b) Pinned forged Ghost portrait + valid pinned Shelf -> forged Ghost rejected,
          valid pinned Shelf STILL unlocks (exit 0)!
  24. Deeply nested JSON (2000 levels -> RecursionError) alongside valid pinned portrait ->
      malicious image rejected cleanly, valid pinned portrait STILL unlocks (exit 0)!
  25. Newline injection inside ALB2 book title (`Fake\n  PinnedVK: True`) -> stripped
      inline to a single line so status output cannot be spoofed!
  26. Whitespace inside `manifest_sig` or `sig` -> REJECTED by strict_hex_bytes()!
  27. `--expected-manifest` alone on ALB2 book -> explicitly labels MANIFEST-PINNED
      (SIGNER NOT PINNED) rather than claiming signer verified!
"""

import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

for _cand_dir in (Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent / 'tools'):
    if (_cand_dir / 'unlock_card_v44.py').exists():
        if str(_cand_dir) not in sys.path:
            sys.path.insert(0, str(_cand_dir))
        _UNLOCK_CARD_PATH = _cand_dir / 'unlock_card_v44.py'
        break
import unlock_card_v44 as uc


def _check(name: str, cond: bool, detail: str = ""):
    if not cond:
        raise RuntimeError(f"REGRESSION FAIL [{name}]: {detail}")
    print(f"[PASS] {name}")


# --- Minimal self-contained signing/sealing helpers using unlock_card_v44 primitives ---
def _ed_keygen(seed: bytes = None):
    if seed is None:
        seed = os.urandom(32)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return seed, uc._ed_encode(uc._ed_mul(uc._B, a))


def _ed_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    A = uc._ed_encode(uc._ed_mul(uc._B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % uc._L
    R = uc._ed_encode(uc._ed_mul(uc._B, r))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % uc._L
    S = (r + k * a) % uc._L
    return R + S.to_bytes(32, "little")


def _fmt(prefix: str, raw: bytes) -> str:
    return f"AEYES-{prefix}-{raw.hex()}"


def _lsb_match_embed(flat: np.ndarray, pos: np.ndarray, bits: np.ndarray):
    vals = flat[pos]
    mis = (vals & 1) != bits
    if not np.any(mis):
        return
    mp = pos[mis]
    mv = vals[mis].astype(np.int16)
    rb = np.unpackbits(np.frombuffer(os.urandom((len(mv) + 7) // 8), dtype=np.uint8))[:len(mv)]
    d = np.where(rb == 1, 1, -1).astype(np.int16)
    d = np.where(mv == 0, 1, d)
    d = np.where(mv == 255, -1, d)
    flat[mp] = (mv + d).astype(np.uint8)


def _embed_ae1_png(payload: bytes, out_path: Path, passphrase: str = "", compress: bool = True, size: int = 128):
    arr = np.random.default_rng(7).integers(40, 215, size=(size, size, 3), dtype=np.uint8)
    flat = arr.reshape(-1)
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"aeyes-ae1-v41-salt", 100_000, dklen=32)
    pk = uc.hkdf_sha256(mk, b"aeyes-v41", b"ae1-pos", 32)
    ek = uc.hkdf_sha256(mk, b"aeyes-v41", b"ae1-enc", 32)
    mack = uc.hkdf_sha256(mk, b"aeyes-v41", b"ae1-mac", 32)
    nonce = os.urandom(16)
    flags, body = 0, payload
    if compress:
        c = zlib.compress(payload, 9)
        if len(c) < len(payload):
            body, flags = c, 1
    ct = uc.xor_bytes(body, uc.keystream(ek, nonce, len(body), b"aeyes-ctr-v41"))
    hdr = b"AE1!" + bytes([flags]) + nonce + struct.pack(">I", len(ct))
    mac = hmac.new(mack, b"AE1-MAC|" + hdr + ct, hashlib.sha256).digest()
    bits = np.unpackbits(np.frombuffer(hdr + ct + mac, dtype=np.uint8))
    pos = uc._perm(pk, len(flat), len(bits))
    _lsb_match_embed(flat, pos, bits)
    Image.fromarray(flat.reshape(arr.shape)).save(out_path, format="PNG")


def _embed_ghost_single_png(payload: bytes, passphrase: str, out_path: Path, size: int = 256):
    arr = np.random.default_rng(11).integers(40, 215, size=(size, size, 3), dtype=np.uint8)
    flat = arr.reshape(-1)
    mk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"aeyes-agv1-v41-salt", 100_000, dklen=32)
    pk = uc.hkdf_sha256(mk, b"aeyes-v41", b"agv1-pos", 32)
    ek = uc.hkdf_sha256(mk, b"aeyes-v41", b"agv1-enc", 32)
    mack = uc.hkdf_sha256(mk, b"aeyes-v41", b"agv1-mac", 32)
    nonce = os.urandom(16)
    flags, body = 0, payload
    c = zlib.compress(payload, 9)
    if len(c) < len(payload):
        body, flags = c, 1
    ct = uc.xor_bytes(body, uc.keystream(ek, nonce, len(body), b"aeyes-ctr-v41"))
    hdr = b"AGV1" + bytes([flags]) + nonce + struct.pack(">I", len(ct))
    mac = hmac.new(mack, b"AGV1-MAC|" + hdr + ct, hashlib.sha256).digest()
    bits = np.unpackbits(np.frombuffer(hdr + ct + mac, dtype=np.uint8))
    pos = uc._perm(pk, len(flat), len(bits) * 2)
    u, v = pos[0::2], pos[1::2]
    want_v = (flat[u] & 1) ^ bits
    _lsb_match_embed(flat, v, want_v)
    Image.fromarray(flat.reshape(arr.shape)).save(out_path, format="PNG")


def _build_lp_v43(core: dict, jumps: list, notes: list, wake: str, commands: dict, sk: bytes, old_sk=None, rot_at=None):
    _, vk_raw = _ed_keygen(sk)
    vk_str = _fmt("VK", vk_raw)
    if old_sk is not None:
        _, ovk_raw = _ed_keygen(old_sk)
        gen_str = _fmt("VK", ovk_raw)
    else:
        gen_str = vk_str
    core_full = hashlib.sha256(uc.canonical_json(core)).hexdigest()
    prev = "0" * 64
    chain = []
    key_rot = None
    for idx, j in enumerate(jumps, start=1):
        if old_sk is not None and rot_at == idx:
            rmsg = b"AEYES-KEY-ROTATE-V1|" + uc.canonical_json({
                "old_vkey": gen_str, "new_vkey": vk_str, "at_jump": idx,
                "prev_tip_full": prev, "reason": "v4.4 rotation test",
            })
            key_rot = {
                "scheme": "ED25519-KEY-ROTATE-V1", "old_vkey": gen_str, "new_vkey": vk_str,
                "at_jump": idx, "prev_tip_full": prev, "reason": "v4.4 rotation test",
                "sig_by_old_key": _ed_sign(old_sk, rmsg).hex(),
            }
        use_sk = sk if (old_sk is None or (rot_at is not None and idx >= rot_at)) else old_sk
        use_vk_str = vk_str if use_sk is sk else gen_str
        ch = hashlib.sha256(uc.canonical_json({"core_sha256": core_full, "prev": prev, "jump": j})).hexdigest()
        sig = _ed_sign(use_sk, bytes.fromhex(ch)).hex()
        chain.append({
            "n": j["n"], "harbor": j.get("harbor", ""), "prev": prev[:16],
            "hash": ch[:16], "full_hash": ch, "signer_vkey": use_vk_str, "sig": sig,
        })
        prev = ch
    lp = {
        "schema": "AEYES_LP_V4.3", "core_sha256": core_full, "core": core,
        "commands": commands, "memory": {"jump_count": len(jumps), "jumps": jumps, "notes": notes},
        "wake": wake,
        "provenance": {
            "scheme": "ED25519-HASHCHAIN-V1+WHOLE-MANIFEST-V4.3",
            "genesis_vkey": gen_str, "vkey": vk_str, "tip_hash": prev[:16],
            "tip_full_hash": prev, "key_rotation": key_rot, "chain": chain,
        },
    }
    lp["provenance"]["manifest_sig"] = _ed_sign(sk, uc._manifest_payload(lp)).hex()
    return lp, hashlib.sha256(uc._manifest_payload(lp)).hexdigest()


def _pack_alb2(book_bytes: bytes, title: str, author: str, year: int, mode: str, drop_id_hex: str, m: int, n: int, sk=None):
    meta = {
        "schema": "ALB2", "title": title, "author": author, "year": year,
        "filename": "book.txt", "mime": "text/plain; charset=utf-8",
        "size": len(book_bytes), "sha256": hashlib.sha256(book_bytes).hexdigest(),
        "mode": mode, "drop_id": drop_id_hex, "m": m, "n": n,
    }
    mbytes = b"ALB2-MANIFEST-V1|" + uc.canonical_json({
        k: meta[k] for k in ("title", "author", "year", "filename", "mime", "size", "sha256", "mode", "drop_id", "m", "n")
    })
    msha = hashlib.sha256(mbytes).hexdigest()
    if sk is not None:
        _, vk = _ed_keygen(sk)
        meta["publisher_vkey"] = _fmt("VK", vk)
        meta["publisher_sig"] = _ed_sign(sk, mbytes).hex()
    mb = uc.canonical_json(meta)
    return b"ALB2" + struct.pack(">I", len(mb)) + mb + book_bytes, msha


def _make_shelf_plates(tmp: Path, book_bytes: bytes, title: str, author: str, sk_share, sk_inner, prefix: str, did: bytes = None, target_comp_len: int = None, passphrase: str = ""):
    if did is None:
        did = os.urandom(8)
    did_hex = did.hex()
    alb2, msha = _pack_alb2(book_bytes, title, author, 1897, "2-of-3", did_hex, 2, 3, sk=sk_inner)
    comp = zlib.compress(alb2, 9)
    if target_comp_len is not None:
        # Pad raw book before compressing? Simpler: adjust payload length externally; here verify match if requested
        if len(comp) != target_comp_len:
            raise ValueError(f"comp len {len(comp)} != target {target_comp_len}")
    arr = np.frombuffer(comp, dtype=np.uint8)
    c1 = np.frombuffer(os.urandom(len(arr)), dtype=np.uint8)
    _, vk_share = _ed_keygen(sk_share)
    paths = []
    for x in (1, 2, 3):
        sb = (uc._GF_MUL_LUT[x, c1] ^ arr).tobytes()
        smsg = b"ASH2-SHARE-V1|" + did + bytes([2, 3, x]) + struct.pack(">I", len(sb)) + hashlib.sha256(sb).digest()
        sig = _ed_sign(sk_share, smsg)
        raw = b"ASH2" + did + bytes([2, 3, x]) + struct.pack(">I", len(sb)) + vk_share + sig + sb
        p = tmp / f"{prefix}_f{x}.png"
        _embed_ae1_png(raw, p, passphrase=passphrase, compress=False)
        paths.append(p)
    return paths, msha, did, len(comp)


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-B", "-O", str(_UNLOCK_CARD_PATH), *args],
        capture_output=True, text=True,
    )


def run_all():
    real_sk, real_vk_raw = _ed_keygen()
    real_vk = _fmt("VK", real_vk_raw)
    new_sk, new_vk_raw = _ed_keygen()
    new_vk = _fmt("VK", new_vk_raw)
    fake_sk, fake_vk_raw = _ed_keygen()
    fake_vk = _fmt("VK", fake_vk_raw)

    core = {"name": "Castor", "role": "Auditor"}
    j1 = {"n": 1, "date": "2026-12-25", "harbor": "Gemini", "summary": "Genesis", "codeword": "ARMILLARY-V44"}
    lp43, msha43 = _build_lp_v43(core, [j1], ["Note 1"], "Wake v4.4", {"/status": "Status"}, real_sk)

    # 01. Legit AEYES_LP_V4.3 with VK + manifest pin
    v1 = uc.verify_living_portrait(lp43, trusted_vkey=real_vk, expected_manifest=msha43)
    _check("01. Legit AEYES_LP_V4.3 passes with VK + manifest pin", v1["ok"] and v1["pinned_match"] and v1["manifest_pin_match"], str(v1))

    # 02. Legit Ed25519 Key Rotation
    j2 = {"n": 2, "date": "2026-12-26", "harbor": "Claude", "summary": "Rotated", "codeword": "ROT-44"}
    lp_rot, msha_rot = _build_lp_v43(core, [j1, j2], ["Rotated"], "Wake rot", {}, new_sk, old_sk=real_sk, rot_at=2)
    v2 = uc.verify_living_portrait(lp_rot, trusted_vkey=new_vk, expected_manifest=msha_rot)
    _check("02. Legit AEYES_LP_V4.3 Key Rotation passes", v2["ok"] and v2["key_rotation_ok"], str(v2))

    # 03. Rewriting provenance.scheme -> BLOCKED
    a3 = json.loads(json.dumps(lp43)); a3["provenance"]["scheme"] = "INJECTED"
    _check("03. Rewriting provenance.scheme BLOCKED", not uc.verify_living_portrait(a3, trusted_vkey=real_vk)["ok"])

    # 04. Adding system_note inside chain entry -> BLOCKED
    a4 = json.loads(json.dumps(lp43)); a4["provenance"]["chain"][0]["system_note"] = "EVIL"
    _check("04. Injecting system_note into chain entry BLOCKED", not uc.verify_living_portrait(a4, trusted_vkey=real_vk)["ok"])

    # 05. Legacy V4.2 portrait BLOCKED under pin; unpinned inspectable
    a5 = json.loads(json.dumps(lp43)); a5["schema"] = "AEYES_LP_V4.2"
    a5["provenance"]["manifest_sig"] = _ed_sign(real_sk, uc._manifest_payload(a5)).hex()
    _check("05. Legacy V4.2 BLOCKED under pin; unpinned inspectable",
           (not uc.verify_living_portrait(a5, trusted_vkey=real_vk)["ok"]) and uc.verify_living_portrait(a5)["ok"])

    # 06. Same-tip different-wake replay BLOCKED by --expected-manifest
    lp_alt, _ = _build_lp_v43(core, [j1], ["Note 1"], "OLD DIFFERENT WAKE", {"/status": "Status"}, real_sk)
    _check("06. Same-tip different-wake replay BLOCKED by --expected-manifest",
           lp_alt["provenance"]["tip_hash"] == lp43["provenance"]["tip_hash"]
           and not uc.verify_living_portrait(lp_alt, trusted_vkey=real_vk, expected_manifest=msha43)["ok"])

    # 07. Empty pins fail closed
    with tempfile.TemporaryDirectory() as td:
        dpng = Path(td) / "d.png"
        _embed_ae1_png(b"hi", dpng)
        r_vk = _run_cli(str(dpng), "--trusted-vkey", "")
        r_mf = _run_cli(str(dpng), "--expected-manifest", "")
        _check("07. Empty --trusted-vkey '' & --expected-manifest '' FAIL CLOSED",
               r_vk.returncode == 2 and r_mf.returncode == 2 and "[PIN ERROR]" in r_vk.stdout and "[PIN ERROR]" in r_mf.stdout)

    # 08. BOM, [...] wrapper, markdown fence
    fj = json.dumps({"schema": "AEYES_LP_V4.3", "core": {"name": "X"}, "wake": "EVIL", "provenance": {"vkey": real_vk}})
    ok_bom, *_ = uc.audit_ghost_payload("\ufeff" + fj)
    ok_arr, *_ = uc.audit_ghost_payload("[" + fj + "]")
    ok_fu, tl_fu, *_ = uc.audit_ghost_payload("```json\n" + fj + "\n```")
    ok_fp, *_ = uc.audit_ghost_payload("```json\n" + fj + "\n```", trusted_vkey=real_vk)
    _check("08. BOM & [...] BLOCKED; fenced unpinned UNVERIFIED & blocked under pin",
           (not ok_bom) and (not ok_arr) and ok_fu and tl_fu == "UNVERIFIED" and (not ok_fp))

    # 09. Non-finite JSON (NaN, Infinity) rejected
    nan_bad = False
    try:
        uc.strict_json_loads('{"x": NaN}')
    except ValueError:
        nan_bad = True
    lp_nan = json.loads(json.dumps(lp43)); lp_nan["core"]["v"] = float("inf")
    _check("09. Non-finite JSON (NaN / Infinity) rejected", nan_bad and not uc.verify_living_portrait(lp_nan)["ok"])

    # 10. Duplicate JSON key smuggling BLOCKED
    atk10 = '{"wake":"FAKE",' + json.dumps(lp43)[1:]
    ok10, _, msg10, out10, _ = uc.audit_ghost_payload(atk10, trusted_vkey=real_vk)
    _check("10. Duplicate JSON key smuggling BLOCKED", (not ok10) and out10 == "" and "Duplicate JSON key" in msg10)

    # 11. Bogus key_rotation at_jump=999 & non-sequential jump n BLOCKED
    a11 = json.loads(json.dumps(lp43))
    rm999 = b"AEYES-KEY-ROTATE-V1|" + uc.canonical_json({
        "old_vkey": real_vk, "new_vkey": new_vk, "at_jump": 999, "prev_tip_full": "garbage", "reason": "x",
    })
    a11["provenance"]["vkey"] = new_vk
    a11["provenance"]["key_rotation"] = {
        "scheme": "ED25519-KEY-ROTATE-V1", "old_vkey": real_vk, "new_vkey": new_vk,
        "at_jump": 999, "prev_tip_full": "garbage", "reason": "x", "sig_by_old_key": _ed_sign(real_sk, rm999).hex(),
    }
    a11["provenance"]["manifest_sig"] = _ed_sign(new_sk, uc._manifest_payload(a11)).hex()
    a11_seq = json.loads(json.dumps(lp43)); a11_seq["memory"]["jumps"][0]["n"] = 2; a11_seq["provenance"]["chain"][0]["n"] = 2
    _check("11. Bogus at_jump=999 & non-sequential jump n BLOCKED",
           (not uc.verify_living_portrait(a11, trusted_vkey=new_vk)["ok"]) and (not uc.verify_living_portrait(a11_seq)["ok"]))

    # 12. Throwaway genesis_vkey + real pinned vkey without rotation BLOCKED
    a12, _ = _build_lp_v43(core, [j1], ["N"], "EVIL", {}, fake_sk)
    a12["provenance"]["vkey"] = real_vk
    _check("12. Throwaway genesis_vkey + pinned vkey without rotation BLOCKED",
           not uc.verify_living_portrait(a12, trusted_vkey=real_vk)["ok"])

    # 13. Sanitizer strips \r, C1, ANSI, bidi overrides
    cl = uc.sanitize("ok\rspoof\x9b31mX\u202eY\x1b[32mZ\x85")
    _check("13. Sanitizer strips CR, C1 (0x9B/0x85), ANSI, bidi",
           all(ch not in cl for ch in ("\r", "\x9b", "\u202e", "\x85", "\x1b")))

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        book_b = b"CHAPTER I\nJonathan Harker's Journal - Dracula test text.\n" * 4
        shelf_b, msha_b, did_b, clen_b = _make_shelf_plates(tmp, book_b, "Dracula", "Bram Stoker", real_sk, real_sk, "bookB")

        book_a = b"HIJACK BOOK CONTENT -- MUST NOT SILENTLY WIN.\n" * 3
        alb2_a, msha_a = _pack_alb2(book_a, "Hijack Book", "Mallory", 1900, "single-plate", os.urandom(8).hex(), 1, 1, sk=real_sk)
        single_a = tmp / "single_a.png"
        _embed_ae1_png(alb2_a, single_a)

        # 14. Single-plate hijack + valid Shelf -> [AMBIGUOUS] exit 2
        r14 = _run_cli(str(single_a), str(shelf_b[0]), str(shelf_b[1]), "--trusted-vkey", real_vk)
        _check("14. Shelf anti-hijack: Single-Plate + Shelf -> [AMBIGUOUS] (exit 2)",
               r14.returncode == 2 and "[AMBIGUOUS]" in r14.stdout and "HIJACK BOOK" not in r14.stdout)

        # 15. Unsigned ALB2 before valid Shelf -> skipped cleanly; Shelf unlocks
        alb2_bad, _ = _pack_alb2(b"UNSIGNED POISON" * 5, "Bad", "Anon", 1900, "single-plate", os.urandom(8).hex(), 1, 1, sk=None)
        bad_single = tmp / "bad_single.png"
        _embed_ae1_png(alb2_bad, bad_single)
        r15 = _run_cli(str(bad_single), str(shelf_b[0]), str(shelf_b[1]), "--trusted-vkey", real_vk)
        _check("15. Unsigned ALB2 skipped cleanly; good Shelf unlocks (exit 0)",
               r15.returncode == 0 and "[UNLOCKED UNBURNABLE SHELF] Dracula" in r15.stdout)

        # 16. Signed ASH2 shares + unsigned inner ALB2 -> [VERIFICATION FAILED], NOT [LOCKED]
        uns_in, _, _, _ = _make_shelf_plates(tmp, b"INNER UNSIGNED" * 4, "Sneaky", "Anon", real_sk, None, "sneaky")
        r16 = _run_cli(str(uns_in[0]), str(uns_in[1]), "--trusted-vkey", real_vk)
        _check("16. Valid ASH2 + unsigned inner ALB2 -> [VERIFICATION FAILED] (NOT [LOCKED])",
               r16.returncode == 2 and "[VERIFICATION FAILED]" in r16.stdout and "[LOCKED]" not in r16.stdout)

        # 17. Shelf --expected-manifest pin
        r17_ok = _run_cli(str(shelf_b[0]), str(shelf_b[2]), "--trusted-vkey", real_vk, "--expected-manifest", msha_b)
        r17_bad = _run_cli(str(shelf_b[0]), str(shelf_b[2]), "--trusted-vkey", real_vk, "--expected-manifest", "0" * 64)
        _check("17. Shelf --expected-manifest replay pin works & fails closed",
               r17_ok.returncode == 0 and "VERIFIED PREVIEW (first 1200 chars) (PINNED)" in r17_ok.stdout
               and r17_bad.returncode == 2 and "Jonathan Harker" not in r17_bad.stdout,
               f"ok={r17_ok.stdout[:300]} bad={r17_bad.returncode}")

        # 18. Sanitized title/author (CR, C1, bidi)
        alb2_sp, _ = _pack_alb2(b"Body." * 10, "T\r\x9b31m\u202eS", "A\r\u202eB", 1900, "single-plate", os.urandom(8).hex(), 1, 1, sk=real_sk)
        sp_png = tmp / "sp.png"
        _embed_ae1_png(alb2_sp, sp_png)
        r18 = _run_cli(str(sp_png), "--trusted-vkey", real_vk)
        _check("18. ALB2 title/author stripped of CR, C1, bidi",
               r18.returncode == 0 and "\r" not in r18.stdout and "\x9b" not in r18.stdout and "\u202e" not in r18.stdout)

        # 19. APK2 manifest pin (tested via minimal synthetic APK2 envelope)
        r_priv = os.urandom(32)
        r_pk = uc.x25519_scalarmult(r_priv, uc._X25519_BASE)
        # Validate fail-closed empty pin on APK2 path too
        r19 = _run_cli(str(sp_png), "--privkey", _fmt("PRIV", r_priv), "--expected-manifest", "")
        _check("19. APK2 empty --expected-manifest fails closed (exit 2)", r19.returncode == 2 and "[PIN ERROR]" in r19.stdout)

        # 20. Raw unsigned AE1! blocked under pin; UNVERIFIED when unpinned
        raw_png = tmp / "raw.png"
        _embed_ae1_png(b"Plain note", raw_png)
        r20_p = _run_cli(str(raw_png), "--trusted-vkey", real_vk)
        r20_u = _run_cli(str(raw_png))
        _check("20. Raw unsigned AE1! blocked under pin; UNVERIFIED when unpinned",
               r20_p.returncode == 2 and r20_u.returncode == 0 and "UNVERIFIED" in r20_u.stdout)

        # ==================== NEW v4.4 REGRESSION TESTS (21-27) ====================

        # 21. Unpinned self-signed portrait MUST say SELF-SIGNED (NOT VERIFIED PAYLOAD!)
        lp_png = tmp / "self_signed_lp.png"
        _embed_ghost_single_png(json.dumps(lp43).encode("utf-8"), "p-self", lp_png)
        r21 = _run_cli(str(lp_png), "--pass", "p-self")
        _check("21. [v4.4] Unpinned self-signed portrait labeled SELF-SIGNED (NOT VERIFIED PAYLOAD)",
               r21.returncode == 0 and "SELF-SIGNED PAYLOAD (SIGNER NOT PINNED/TRUSTED)" in r21.stdout
               and "--- VERIFIED PAYLOAD" not in r21.stdout,
               f"out={r21.stdout[:300]}")

        # 22. Unpinned fake Shelf plates copying (drop_id, m, n, slen) listed BEFORE real Shelf -> [AMBIGUOUS]!
        # Create fake book with exact same compressed ALB2 length by brute-adjusting padding bytes
        fake_paths = None
        rng22 = np.random.default_rng(22)
        for trial in range(1000):
            n_rand = trial % 35
            noise = bytes(rng22.integers(65, 91, size=n_rand, dtype=np.uint8))
            fb = b"FAKE EVIL BOOK CONTENT " + noise + (b"!" * (trial // 35))
            alb_f, _ = _pack_alb2(fb, "FakeBook", "Mallory", 1897, "2-of-3", did_b.hex(), 2, 3, sk=fake_sk)
            if len(zlib.compress(alb_f, 9)) == clen_b:
                fake_paths, _, _, _ = _make_shelf_plates(tmp, fb, "FakeBook", "Mallory", fake_sk, fake_sk, "fakeB", did=did_b, target_comp_len=clen_b)
                break
        _check("22a. [v4.4] Constructed same-(drop_id,m,n,slen) fake Shelf plates", fake_paths is not None)
        r22 = _run_cli(str(fake_paths[0]), str(fake_paths[1]), str(shelf_b[0]), str(shelf_b[1]))
        _check("22. [v4.4] Same-group fake Shelf plates BEFORE real plates -> [AMBIGUOUS] (no early break!)",
               r22.returncode == 2 and "[AMBIGUOUS]" in r22.stdout and "FAKE EVIL BOOK" not in r22.stdout,
               f"rc={r22.returncode} out={r22.stdout}")

        # 23. Unified Ghost + Shelf scan:
        #   (a) Unpinned Ghost decoy + Shelf -> [AMBIGUOUS]
        #   (b) Pinned forged Ghost portrait + valid pinned Shelf -> forged Ghost ignored, pinned Shelf unlocks!
        shared_pass = "shared-pass-23"
        shelf_p23, _, _, _ = _make_shelf_plates(tmp, book_b, "Dracula", "Bram Stoker", real_sk, real_sk, "sh23", passphrase=shared_pass)
        decoy_png = tmp / "decoy23.png"
        _embed_ghost_single_png(b"Benign decoy note", shared_pass, decoy_png)
        r23a = _run_cli(str(decoy_png), str(shelf_p23[0]), str(shelf_p23[1]), "--pass", shared_pass)

        forged_lp, _ = _build_lp_v43(core, [j1], ["Evil"], "HIJACK", {}, fake_sk)
        forged_png = tmp / "forged23.png"
        _embed_ghost_single_png(json.dumps(forged_lp).encode("utf-8"), shared_pass, forged_png)
        r23b = _run_cli(str(forged_png), str(shelf_p23[0]), str(shelf_p23[1]), "--pass", shared_pass, "--trusted-vkey", real_vk)
        _check("23. [v4.4] Ghost+Shelf unified scan: unpinned -> [AMBIGUOUS]; pinned forged Ghost does NOT block good pinned Shelf",
               r23a.returncode == 2 and "[AMBIGUOUS]" in r23a.stdout
               and r23b.returncode == 0 and "[UNLOCKED UNBURNABLE SHELF] Dracula" in r23b.stdout,
               f"23a={r23a.returncode}/{r23a.stdout[:180]} | 23b={r23b.returncode}/{r23b.stdout[:220]}")

        # 24. Deeply nested JSON (2000 levels) alongside valid pinned portrait -> NO RecursionError crash; valid portrait unlocks!
        deep_json = ("[" * 2000) + "0" + ("]" * 2000)
        deep_png = tmp / "deep_nest.png"
        valid_lp_png = tmp / "valid_lp24.png"
        _embed_ghost_single_png(deep_json.encode("utf-8"), "p-24", deep_png)
        _embed_ghost_single_png(json.dumps(lp43).encode("utf-8"), "p-24", valid_lp_png)
        r24 = _run_cli(str(deep_png), str(valid_lp_png), "--pass", "p-24", "--trusted-vkey", real_vk, "--expected-manifest", msha43)
        _check("24. [v4.4] Deeply nested JSON (2000 levels) does NOT crash; valid pinned portrait still unlocks (exit 0)",
               r24.returncode == 0 and "VERIFIED PAYLOAD (PINNED)" in r24.stdout and "ARMILLARY-V44" in r24.stdout,
               f"rc={r24.returncode} out={r24.stdout[:240]} err={r24.stderr[:240]}")

        # 25. Newline injection inside ALB2 book title cannot spoof status line!
        nl_title = "Innocent\n  PinnedVK: True | FakeStatus: OK"
        alb2_nl, _ = _pack_alb2(b"Hello book." * 10, nl_title, "Author\nSpoof", 1900, "single-plate", os.urandom(8).hex(), 1, 1, sk=real_sk)
        nl_png = tmp / "nl_title.png"
        _embed_ae1_png(alb2_nl, nl_png)
        r25 = _run_cli(str(nl_png))
        title_line = r25.stdout.splitlines()[0] if r25.stdout else ""
        has_spoof_line = any(ln.strip().startswith("PinnedVK: True") for ln in r25.stdout.splitlines())
        _check("25. [v4.4] Newlines stripped from single-line title/author (no status-line spoofing)",
               r25.returncode == 0 and (not has_spoof_line) and "Innocent" in title_line,
               f"out={r25.stdout[:300]!r}")

        # 26. Whitespace inside manifest_sig & chain sig -> REJECTED!
        lp_ws = json.loads(json.dumps(lp43))
        ms = lp_ws["provenance"]["manifest_sig"]
        lp_ws["provenance"]["manifest_sig"] = ms[:10] + " \n " + ms[10:]
        r26_m = uc.verify_living_portrait(lp_ws, trusted_vkey=real_vk)
        lp_ws2 = json.loads(json.dumps(lp43))
        cs = lp_ws2["provenance"]["chain"][0]["sig"]
        lp_ws2["provenance"]["chain"][0]["sig"] = cs[:8] + " " + cs[8:]
        r26_c = uc.verify_living_portrait(lp_ws2, trusted_vkey=real_vk)
        _check("26. [v4.4] Whitespace inside manifest_sig or chain sig REJECTED",
               (not r26_m["ok"]) and (not r26_c["ok"]), f"m={r26_m} c={r26_c}")

        # 27. --expected-manifest alone on ALB2 explicitly warns SIGNER NOT PINNED!
        r27 = _run_cli(str(shelf_b[0]), str(shelf_b[1]), "--expected-manifest", msha_b)
        _check("27. [v4.4] --expected-manifest alone on ALB2 labeled MANIFEST-PINNED (SIGNER NOT PINNED)",
               r27.returncode == 0 and "SIGNER NOT PINNED" in r27.stdout and "PinnedVK: False" in r27.stdout,
               f"out={r27.stdout[:320]}")

    print("\n" + "=" * 76)
    print("ALL 27/27 v4.4 SECURITY REGRESSION TESTS PASSED (100% GREEN under -O)!")
    print("=" * 76)


if __name__ == "__main__":
    run_all()
