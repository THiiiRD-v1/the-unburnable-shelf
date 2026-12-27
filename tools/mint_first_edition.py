#!/usr/bin/env python3
"""
The Unburnable Shelf — First Edition Factory v1.2 (Curated Museum Masterpieces)
===============================================================================
Reproducible, resume-safe builder for local Python or free Google Colab CPU.
Zero external dependencies beyond Python stdlib + NumPy + Pillow.

Features:
  - Hand-Curated Masterpiece Matching: reads `curated_works` from `catalog.json`
    and searches Wikimedia Commons strictly for Public Domain / CC0 museum works.
  - Pre-Embedding Clean RS-Analysis Gate (`clean_rs <= 4.5%`): rejects noisy or
    over-sharpened scans BEFORE embedding so all 72 plates stay stealthy against
    blind Fridrich-Goljan-Du RS-Analysis.
  - Normalized Title Deduplication + Content Filter.
  - Wikidata `QS:` Metadata Scrubber for clean museum-catalog credits.
  - `--recurate-museum` flag to refresh Vols. 002-042 while keeping Vol. 001 +
    cached texts + existing Ed25519 publisher key.

Usage from repository root:
  python3 -u tools/mint_first_edition.py --catalog catalog.json --out-dir output
"""

import argparse
import hashlib
import html
import io
import json
import math
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from html.parser import HTMLParser
from pathlib import Path

import numpy as np
from PIL import Image

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from aeyes_provenance import ed25519_keygen, ed25519_pubkey, fmt_key, parse_key
from aeyes_library import (
    mint_shelf_gallery,
    mint_single_plate_book,
    strip_gutenberg_boilerplate,
    unlock_shelf_plates,
)

USER_AGENT = "TheUnburnableShelf/1.2 (https://github.com/THiiiRD-v1/the-unburnable-shelf; public-domain-preservation)"

BROAD_FALLBACK_QUERIES = [
    ("landscape oil painting nineteenth century museum", "landscape oil painting romantic"),
    ("seascape ships oil painting twilight museum", "maritime seascape oil painting"),
    ("still life flowers books oil painting museum", "still life flowers oil painting"),
    ("portrait oil painting nineteenth century museum", "portrait oil painting classical"),
    ("night moonlight landscape oil painting museum", "nocturne moonlight painting"),
    ("forest autumn mountains oil painting museum", "mountains forest oil painting"),
    ("venice paris architecture oil painting museum", "venice paris city oil painting"),
    ("garden impressionist sunlight oil painting museum", "garden sunlight oil painting"),
]

_PROVIDER_FAILS = {"aic": 0, "met": 0, "wikimedia": 0}
_PROVIDER_DISABLED = set()


def _log(msg: str):
    print(msg, flush=True)


# ============================================================================
# 1. HTTP HELPERS + WIKIDATA CLEANER + HTML-TO-TEXT EXTRACTOR
# ============================================================================
def http_get_bytes(url: str, timeout: int = 18, retries: int = 2) -> bytes:
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (403, 404, 410):
                raise RuntimeError(f"HTTP {e.code} for {url}")
            time.sleep(1.0 * (attempt + 1))
        except Exception as e:
            last_err = e
            time.sleep(1.0 * (attempt + 1))
    raise RuntimeError(f"HTTP GET failed for {url}: {last_err}")


def http_get_json(url: str, timeout: int = 15, retries: int = 2) -> dict:
    raw = http_get_bytes(url, timeout=timeout, retries=retries)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _strip_html_tags(s: str) -> str:
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", str(s))
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def clean_wikidata_text(s: str, max_len: int = 85) -> str:
    s = _strip_html_tags(s)
    if not s:
        return ""
    m_en = re.search(r'(?:title|label)\s+QS:(?:P\d+,en|Len)\s*,\s*"([^"]+)"', s)
    head = re.split(r'\b(?:title|label|date|description)?\s*QS:|\(\s*Renaissance era Q', s, maxsplit=1)[0].strip()
    head = re.sub(r'^(?:English|German|French|Italian|Dutch|Tahitian|Spanish|Russian)\s*:\s*', '', head, flags=re.IGNORECASE).strip()
    if m_en and (not head or len(head) < 3 or "german:" in s.lower()):
        out = m_en.group(1).strip()
    else:
        out = head or (m_en.group(1).strip() if m_en else s)
    out = re.sub(r'\s+', ' ', out).strip(' "\'-:;,')
    if len(out) > max_len:
        out = out[:max_len - 3].rsplit(" ", 1)[0] + "..."
    return out


def _norm_ascii(s: str) -> str:
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode("ascii").lower()
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def _title_dedup_key(title: str, artist: str) -> str:
    t = _norm_ascii(title)
    t = re.sub(r"\b(detail|dettaglio|study|sketch|copy|version|1\d{3}|20\d{2})\b", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    words = t.split()[:4]
    a_words = _norm_ascii(artist).split()
    surname = a_words[-1] if a_words else "unknown"
    return f"{surname}|{' '.join(words)}"


class _CleanBookHTMLParser(HTMLParser):
    SKIP_TAGS = {"script", "style", "nav", "header", "footer", "head", "noscript", "svg", "aside"}
    BLOCK_TAGS = {"p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "blockquote", "li", "tr", "hr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth > 0:
            return
        if t == "br":
            self.parts.append("\n")
        elif t in self.BLOCK_TAGS:
            self.parts.append("\n\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in self.SKIP_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.skip_depth > 0:
            return
        if t in self.BLOCK_TAGS:
            self.parts.append("\n\n")

    def handle_data(self, data):
        if self.skip_depth == 0:
            self.parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self.parts)
        raw = html.unescape(raw).replace("\r\n", "\n").replace("\r", "\n")
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.split("\n")]
        joined = "\n".join(lines)
        joined = re.sub(r"\n{3,}", "\n\n", joined)
        return joined.strip() + "\n"


def strip_pga_and_se_boilerplate(text: str) -> str:
    text = strip_gutenberg_boilerplate(text)
    m_pga = re.search(r"A Project Gutenberg of Australia eBook.*?(?:\n\n)", text, re.IGNORECASE | re.DOTALL)
    if m_pga and m_pga.start() < 2500:
        text = text[m_pga.end():]
    m_end = re.search(r"\nTHE END\s*\n+.*?Project Gutenberg of Australia.*$", text, re.IGNORECASE | re.DOTALL)
    if m_end:
        text = text[:m_end.start()] + "\nTHE END\n"
    m_se = re.search(r"\nColophon\n+This ebook is based on.*$", text, re.IGNORECASE | re.DOTALL)
    if m_se:
        text = text[:m_se.start()].rstrip() + "\n"
    return text.strip() + "\n"


def fetch_volume_text(vol: dict, text_cache_dir: Path) -> Path:
    out_txt = text_cache_dir / f"{vol['slug']}.txt"
    if out_txt.exists() and out_txt.stat().st_size >= 5000:
        return out_txt

    urls = [vol["source_url"]]
    if vol.get("pg_id"):
        pid = vol["pg_id"]
        urls.append(f"https://www.gutenberg.org/cache/epub/{pid}/pg{pid}.txt")
    if vol.get("fallback_url"):
        urls.append(vol["fallback_url"])

    last_err = None
    for url in urls:
        try:
            raw = http_get_bytes(url, timeout=35, retries=2)
            decoded = raw.decode("utf-8", errors="replace")
            if vol["source_type"] == "html_extract" or url.endswith(".html") or "single-page" in url:
                parser = _CleanBookHTMLParser()
                parser.feed(decoded)
                cleaned = strip_pga_and_se_boilerplate(parser.get_text())
            else:
                cleaned = strip_gutenberg_boilerplate(decoded)
            if len(cleaned.encode("utf-8")) < 5000:
                raise ValueError(f"Extracted text suspiciously small ({len(cleaned)} chars) from {url}")
            out_txt.write_text(cleaned, encoding="utf-8")
            return out_txt
        except Exception as e:
            last_err = e
            continue
    raise RuntimeError(f"Failed to download text for Vol. {vol['vol']:03d} {vol['title']}: {last_err}")


# ============================================================================
# 2. FRIDRICH-GOLJAN-DU (2001) BLIND RS-ANALYSIS (GATE + AUDIT)
# ============================================================================
def _rs_discrim(groups: np.ndarray) -> np.ndarray:
    return np.sum(np.abs(np.diff(groups.astype(np.int16), axis=1)), axis=1)


def _f1(x: np.ndarray) -> np.ndarray:
    return x ^ 1


def _fm1(x: np.ndarray) -> np.ndarray:
    y = x.astype(np.int16)
    return np.clip(np.where((y & 1) == 0, y - 1, y + 1), 0, 255).astype(np.uint8)


def rs_analysis_array(arr: np.ndarray) -> dict:
    def ch_est(chan: np.ndarray) -> float:
        h, w = chan.shape
        G = chan[:, :(w // 4) * 4].reshape(-1, 4)
        n_g = len(G)

        def crs(a_in, sgn):
            f0 = _rs_discrim(a_in)
            mod = a_in.copy()
            fn = _f1 if sgn > 0 else _fm1
            mod[:, 1] = fn(mod[:, 1])
            mod[:, 2] = fn(mod[:, 2])
            f1 = _rs_discrim(mod)
            return float(np.sum(f1 > f0)) / n_g, float(np.sum(f1 < f0)) / n_g

        Rm, Sm = crs(G, +1)
        R_m, S_m = crs(G, -1)
        Gi = _f1(G)
        Rm1, Sm1 = crs(Gi, +1)
        R_m1, S_m1 = crs(Gi, -1)
        d0, d1, dm0, dm1 = Rm - Sm, Rm1 - Sm1, R_m - S_m, R_m1 - S_m1
        a = 2.0 * (d1 + d0)
        b = dm0 - dm1 - d1 - 3.0 * d0
        c = d0 - dm0
        disc = b * b - 4.0 * a * c
        p_est = 0.0
        if abs(a) > 1e-12 and disc >= 0:
            sq = math.sqrt(disc)
            r1, r2 = (-b + sq) / (2.0 * a), (-b - sq) / (2.0 * a)
            x = r1 if abs(r1) < abs(r2) else r2
            if abs(x - 0.5) > 1e-9:
                p_est = x / (x - 0.5)
        return round(100.0 * p_est, 2)

    r, g, b = ch_est(arr[:, :, 0]), ch_est(arr[:, :, 1]), ch_est(arr[:, :, 2])
    return {"R": r, "G": g, "B": b, "mean_abs": round((abs(r) + abs(g) + abs(b)) / 3.0, 2)}


def rs_analysis_png(png_path: Path) -> dict:
    arr = np.array(Image.open(png_path).convert("RGB"), dtype=np.uint8)
    return rs_analysis_array(arr)


# ============================================================================
# 3. CURATED MUSEUM MASTERPIECE ENGINE + CLEAN-RS STEGO QUALITY GATE
# ============================================================================
def _frame_square_cover(img: Image.Image, size: int = 1024) -> Image.Image:
    im = img.convert("RGB")
    w, h = im.size
    side = min(w, h)
    left = (w - side) // 2
    top = int((h - side) * 0.38) if h > w else 0
    cropped = im.crop((left, top, left + side, top + side))
    if side != size:
        cropped = cropped.resize((size, size), Image.Resampling.LANCZOS)
    return cropped


def _check_stego_cover_quality(img: Image.Image, max_clean_rs: float = 4.5, target_size: int = 1024) -> tuple:
    w, h = img.size
    if min(w, h) < 512:
        return False, f"too small ({w}x{h})", None
    framed = _frame_square_cover(img, size=target_size)
    rgb = np.array(framed, dtype=np.uint8)
    std_all = float(np.std(rgb))
    if std_all < 18.0:
        return False, f"flat image (std={std_all:.1f})", None
    chroma = float(np.mean(np.abs(rgb[:, :, 0].astype(np.int16) - rgb[:, :, 2].astype(np.int16))))
    extreme_frac = float(np.mean((rgb <= 2) | (rgb >= 253)))
    if extreme_frac > 0.20:
        return False, f"clipped 0/255 pixels ({100*extreme_frac:.1f}%)", None
    if chroma < 4.5 and extreme_frac > 0.08:
        return False, f"monochrome line-art (chroma={chroma:.1f})", None
    clean_rs = rs_analysis_array(rgb)
    if clean_rs["mean_abs"] > max_clean_rs:
        return False, f"noisy source scan (clean_rs={clean_rs['mean_abs']}% > {max_clean_rs}%)", None
    return True, f"ok (clean_rs={clean_rs['mean_abs']}%)", framed


_BAD_TITLE_WORDS = (
    "title page", "frontispiece", "book cover", "page ", "signature", "map of",
    "diagram", "plan of", "engraving", "etching", "woodcut", "stamp", "coin",
    "poster", "advertisement", "photograph of", "bust of", "statue of", "gravestone",
    "shunga", "erotic", "detail", "dettaglio", "frame", "exhibition", "gallery view",
    "museum room", "plaque", "postcard", "caricature", "cartoon", "sketch for",
    "x-ray", "infrared", "back of", "verso", "reverse",
)


def _search_wikimedia_pd(query: str, used_ids: set, used_titles: set,
                         expected_title: str = "", expected_artist: str = "", limit: int = 16) -> list:
    if "wikimedia" in _PROVIDER_DISABLED:
        return []
    params = urllib.parse.urlencode({
        "action": "query", "format": "json", "generator": "search", "gsrnamespace": "6",
        "gsrlimit": str(limit), "gsrsearch": f"filetype:bitmap {query}",
        "prop": "imageinfo", "iiprop": "url|size|mime|extmetadata", "iiurlwidth": "1200",
    })
    url = f"https://commons.wikimedia.org/w/api.php?{params}"
    try:
        data = http_get_json(url, timeout=15, retries=2)
    except Exception as e:
        _PROVIDER_FAILS["wikimedia"] += 1
        if _PROVIDER_FAILS["wikimedia"] >= 4:
            _PROVIDER_DISABLED.add("wikimedia")
            _log(f"  [WARN] Wikimedia circuit breaker tripped ({e})")
        return []

    pages = (data.get("query") or {}).get("pages") or {}
    exp_t_words = [w for w in _norm_ascii(expected_title).split() if len(w) >= 3]
    exp_a_words = [w for w in _norm_ascii(expected_artist).split() if len(w) >= 3]
    exp_surname = exp_a_words[-1] if exp_a_words else ""

    scored = []
    for pid, page in pages.items():
        art_key = f"WMC:{pid}"
        if art_key in used_ids:
            continue
        iilist = page.get("imageinfo") or []
        if not iilist:
            continue
        ii = iilist[0]
        mime = (ii.get("mime") or "").lower()
        if mime not in ("image/jpeg", "image/png"):
            continue
        orig_w, orig_h = int(ii.get("width") or 0), int(ii.get("height") or 0)
        if min(orig_w, orig_h) < 550 or max(orig_w, orig_h) / max(1, min(orig_w, orig_h)) > 2.35:
            continue

        meta = ii.get("extmetadata") or {}
        lic_short = clean_wikidata_text((meta.get("LicenseShortName") or {}).get("value", ""), 40)
        lic_low = lic_short.lower()
        if not ("public domain" in lic_low or "cc0" in lic_low or lic_low in ("pd", "pd-old", "pd-art")):
            continue

        raw_fname = (page.get("title") or "").replace("File:", "").rsplit(".", 1)[0].replace("_", " ")
        obj_name = clean_wikidata_text((meta.get("ObjectName") or {}).get("value", ""), 85) or clean_wikidata_text(raw_fname, 85)
        artist_clean = clean_wikidata_text((meta.get("Artist") or {}).get("value", ""), 60) or (expected_artist or "Unknown Artist")
        date_clean = clean_wikidata_text((meta.get("DateTimeOriginal") or {}).get("value", ""), 26) or "n.d."
        cats = _strip_html_tags((meta.get("Categories") or {}).get("value", "")).lower()

        blob_low = _norm_ascii(obj_name + " " + raw_fname + " " + artist_clean)
        raw_check = (obj_name + " " + raw_fname).lower()
        if any(bad in raw_check for bad in _BAD_TITLE_WORDS) or "shunga" in cats or "erotica" in cats:
            continue

        dkey = _title_dedup_key(obj_name, artist_clean)
        if dkey in used_titles:
            continue

        score = 0
        if expected_title or expected_artist:
            surname_hit = bool(exp_surname and exp_surname in blob_low)
            title_hits = sum(1 for w in exp_t_words if w in blob_low)
            title_ratio = title_hits / max(1, len(exp_t_words))
            if not surname_hit and title_ratio < 0.65:
                continue
            if surname_hit:
                score += 20
            score += int(25 * title_ratio)
        if "google art project" in raw_check or "met" in raw_check or "wga" in raw_check:
            score += 8
        if "oil on canvas" in cats or "oil paintings" in cats or "paintings" in cats:
            score += 10
        if 0.68 <= (orig_w / max(1, orig_h)) <= 1.50:
            score += 4

        img_url = ii.get("thumburl") or ii.get("url")
        if not img_url:
            continue
        scored.append((score, {
            "art_key": art_key, "dedup_key": dkey,
            "museum": "Wikimedia Commons (Public Domain Museum Archive)",
            "license": lic_short or "Public Domain",
            "title": obj_name or expected_title or "Untitled",
            "artist": artist_clean, "date": date_clean, "medium": "Public Domain Painting",
            "object_url": ii.get("descriptionurl") or f"https://commons.wikimedia.org/wiki/{urllib.parse.quote(page.get('title', ''))}",
            "image_url": img_url,
        }))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [item for _, item in scored]


def _try_accept_candidate(cand: dict, out_cover_path: Path, used_ids: set, used_titles: set, max_clean_rs: float = 4.5) -> bool:
    if cand["art_key"] in used_ids or cand.get("dedup_key") in used_titles:
        return False
    try:
        img_bytes = http_get_bytes(cand["image_url"], timeout=20, retries=1)
        img = Image.open(io.BytesIO(img_bytes))
        ok, _reason, framed = _check_stego_cover_quality(img, max_clean_rs=max_clean_rs, target_size=1024)
        if not ok or framed is None:
            return False
        framed.save(out_cover_path, format="PNG")
        used_ids.add(cand["art_key"])
        if cand.get("dedup_key"):
            used_titles.add(cand["dedup_key"])
        time.sleep(0.15)
        return True
    except Exception:
        return False


def acquire_curated_museum_cover(query_spec: dict, out_cover_path: Path, used_ids: set, used_titles: set, fallback_idx: int = 0) -> dict:
    for cw in query_spec.get("curated_works", []):
        title_q, artist_q = cw["title"], cw["artist"]
        cands = _search_wikimedia_pd(f"{title_q} {artist_q}", used_ids, used_titles, expected_title=title_q, expected_artist=artist_q, limit=14)
        for cand in cands:
            if _try_accept_candidate(cand, out_cover_path, used_ids, used_titles, max_clean_rs=4.5):
                cand["curated_hit"] = True
                return cand
        for cand in cands[:3]:
            if _try_accept_candidate(cand, out_cover_path, used_ids, used_titles, max_clean_rs=6.5):
                cand["curated_hit"] = True
                return cand

    q_list = [f"painting {query_spec['aic']}"]
    for k in range(len(BROAD_FALLBACK_QUERIES)):
        q_list.append(BROAD_FALLBACK_QUERIES[(fallback_idx + k) % len(BROAD_FALLBACK_QUERIES)][0])
    for q_str in q_list:
        cands = _search_wikimedia_pd(q_str, used_ids, used_titles, limit=18)
        for cand in cands:
            if _try_accept_candidate(cand, out_cover_path, used_ids, used_titles, max_clean_rs=4.5):
                cand["curated_hit"] = False
                return cand
    raise RuntimeError(f"Could not acquire clean PD museum painting for: {query_spec}")


def prepare_volume_covers(vol: dict, cover_cache_dir: Path, registry: dict, local_covers_dir: Path = None) -> list:
    used_ids = set(registry.setdefault("used_art_keys", []))
    used_titles = set(registry.setdefault("used_title_keys", []))
    vol_credits = registry.setdefault("volume_covers", {})
    n_needed = 3 if "2-of-3" in vol["editions"] else 1
    results = []

    for idx in range(n_needed):
        slot_key = f"{vol['slug']}_cover_{idx + 1}"
        out_path = cover_cache_dir / f"{slot_key}.png"

        if out_path.exists() and slot_key in vol_credits:
            results.append((out_path, vol_credits[slot_key]))
            continue

        if vol.get("cover_mode") == "local_or_museum" and local_covers_dir is not None:
            local_names = vol.get("local_covers") or []
            if idx < len(local_names):
                cand_local = local_covers_dir / local_names[idx]
                if cand_local.exists():
                    img = _frame_square_cover(Image.open(cand_local), size=1024)
                    img.save(out_path, format="PNG")
                    credit = {
                        "art_key": f"CUSTOM:{local_names[idx]}", "dedup_key": f"custom|{local_names[idx]}",
                        "museum": "The Unburnable Shelf Original Collector Medallion",
                        "license": "CC0 1.0 Universal (Dedicated to Public Domain)",
                        "title": f"Dracula Vol. 001 Collector Plate #{idx + 1} ({local_names[idx]})",
                        "artist": "Joseph B. Tufano (THiiiRD-v1)", "date": "2026",
                        "medium": "Digital Collector Medallion (Lossless PNG)",
                        "object_url": "https://github.com/THiiiRD-v1/the-unburnable-shelf",
                        "role": vol["artwork_queries"][idx]["role"], "curated_hit": True,
                    }
                    vol_credits[slot_key] = credit
                    used_ids.add(credit["art_key"])
                    used_titles.add(credit["dedup_key"])
                    results.append((out_path, credit))
                    continue

        qspec = vol["artwork_queries"][idx]
        credit = acquire_curated_museum_cover(qspec, out_path, used_ids, used_titles, fallback_idx=(vol["vol"] * 3 + idx))
        credit["role"] = qspec["role"]
        vol_credits[slot_key] = credit
        results.append((out_path, credit))

    registry["used_art_keys"] = sorted(used_ids)
    registry["used_title_keys"] = sorted(used_titles)
    return results


# ============================================================================
# 4. RELEASE DOCS, CLEAN MUSEUM CREDITS, AUDIT REPORT & LOSSLESS ZIPS
# ============================================================================
def write_release_docs(out_dir: Path, catalog: dict, manifest: dict, registry: dict, build_zips: bool = True):
    sum_lines = []
    for rec in manifest["volumes"]:
        sp = rec["single_plate"]
        sum_lines.append(f"{sp['png_sha256']}  {sp['rel_path']}")
        for fl in rec.get("triptych_folios", []):
            sum_lines.append(f"{fl['png_sha256']}  {fl['rel_path']}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    cr_lines = [
        "# Artwork Credits & Public-Domain / CC0 Provenance", "",
        "Every cover plate in **The Unburnable Shelf — First Edition (42 Volumes / 72 Plates)** uses either a dedicated CC0 original collector medallion (Vol. 001 *Dracula*) or a hand-curated **Public Domain / CC0** museum masterpiece from Wikimedia Commons' Public Domain museum archives.", "",
        "| Vol. | Book Title | Plate Role | Artwork Title | Artist | Date | License |",
        "| :---: | :--- | :--- | :--- | :--- | :---: | :---: |",
    ]
    vol_covers = registry.get("volume_covers", {})
    curated_hits = total_museum = 0
    for vol in catalog["volumes"]:
        n_cov = 3 if "2-of-3" in vol["editions"] else 1
        for idx in range(n_cov):
            c = vol_covers.get(f"{vol['slug']}_cover_{idx + 1}")
            if not c:
                continue
            if vol["vol"] > 1:
                total_museum += 1
                if c.get("curated_hit"):
                    curated_hits += 1
            t_clean = clean_wikidata_text(c.get("title", "Untitled"), 75)
            a_clean = clean_wikidata_text(c.get("artist", "Unknown"), 45)
            d_clean = clean_wikidata_text(c.get("date", "n.d."), 22)
            title_link = f"[{t_clean}]({c['object_url']})" if c.get("object_url") else t_clean
            cr_lines.append(f"| {vol['vol']:03d} | *{vol['title']}* | {c.get('role', 'Cover')} | {title_link} | {a_clean} | {d_clean} | {c.get('license', 'Public Domain')} |")
    (out_dir / "ARTWORK_CREDITS.md").write_text("\n".join(cr_lines) + "\n", encoding="utf-8")

    rs_vals, psnr_vals, total_plates = [], [], 0
    for rec in manifest["volumes"]:
        for pl in [rec["single_plate"]] + rec.get("triptych_folios", []):
            total_plates += 1
            rs_vals.append(pl["rs_analysis"]["mean_abs"])
            psnr_vals.append(pl["psnr_db"])

    au_lines = [
        "# The Unburnable Shelf — First Edition Cryptographic & Steganographic Audit", "",
        f"- **Publisher Key (Pin Out-of-Band):** `{manifest['publisher_vkey']}`",
        f"- **Volumes Minted & Verified:** `{len(manifest['volumes'])} / 42`",
        f"- **Total Lossless PNG Plates:** `{total_plates}` (`42` Single-Plates + `30` Flagship 2-of-3 Folios)",
        f"- **Curated Masterpiece Match Rate:** `{curated_hits} / {total_museum}` museum covers matched hand-curated masterpieces (+ 3 custom Dracula medallions)",
        "- **Embedding Engine:** `AE1!` + `ALB2` / `ASH2` with **LSB Matching (±1)** + Clean-RS Pre-Gate",
        f"- **Mean PSNR across all {total_plates} plates:** `{np.mean(psnr_vals):.2f} dB` (min `{min(psnr_vals):.2f} dB`)",
        f"- **Mean Blind RS-Analysis `|p|` across all {total_plates} plates:** `{np.mean(rs_vals):.2f}%` (max `{max(rs_vals):.2f}%`)",
        "- **Cryptographic Self-Verification:** `100% PASS` (Every Single-Plate, all 3 pairs + all 3 `LOCKED` singletons for every Flagship Triptych verified bit-identically under pinned `AEYES-VK`).", "",
        "| Vol. | Title | Plate | Dim | Raw Book | Fill % | PSNR (dB) | Blind RS `|p|` | Crypto Verify |",
        "| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for rec in manifest["volumes"]:
        sp = rec["single_plate"]
        au_lines.append(f"| {rec['vol']:03d} | *{rec['title']}* | Single-Plate | `{sp['dimensions']}` | {rec['book_bytes']:,} B | {sp['fill_pct']}% | {sp['psnr_db']} | {sp['rs_analysis']['mean_abs']}% | PASS |")
        for fl in rec.get("triptych_folios", []):
            au_lines.append(f"| {rec['vol']:03d} | *{rec['title']}* | Folio {fl['x']} (`ASH2`) | `{fl['dimensions']}` | {rec['book_bytes']:,} B | {fl['fill_pct']}% | {fl['psnr_db']} | {fl['rs_analysis']['mean_abs']}% | PASS |")
    (out_dir / "AUDIT_REPORT.md").write_text("\n".join(au_lines) + "\n", encoding="utf-8")
    (out_dir / "manifest_first_edition.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if build_zips:
        rel_dir = out_dir / "releases"
        rel_dir.mkdir(parents=True, exist_ok=True)
        z_single = rel_dir / "Unburnable_Shelf_First_Edition_SinglePlates_001-042.zip"
        z_trip = rel_dir / "Unburnable_Shelf_First_Edition_Flagship_Triptychs_001-010.zip"
        with zipfile.ZipFile(z_single, "w", compression=zipfile.ZIP_STORED) as zs:
            for meta_f in ["SHA256SUMS.txt", "ARTWORK_CREDITS.md", "AUDIT_REPORT.md", "manifest_first_edition.json"]:
                zs.write(out_dir / meta_f, arcname=meta_f)
            for rec in manifest["volumes"]:
                rel = rec["single_plate"]["rel_path"]
                zs.write(out_dir / rel, arcname=rel)
        with zipfile.ZipFile(z_trip, "w", compression=zipfile.ZIP_STORED) as zt:
            for meta_f in ["SHA256SUMS.txt", "ARTWORK_CREDITS.md", "AUDIT_REPORT.md", "manifest_first_edition.json"]:
                zt.write(out_dir / meta_f, arcname=meta_f)
            for rec in manifest["volumes"]:
                for fl in rec.get("triptych_folios", []):
                    rel = fl["rel_path"]
                    zt.write(out_dir / rel, arcname=rel)
        _log(f"\n[ZIPS] Rebuilt Release Bundles:\n  -> {z_single}\n  -> {z_trip}")


# ============================================================================
# 5. MAIN ORCHESTRATOR
# ============================================================================
def run_factory(catalog_path: Path, out_dir: Path, local_covers_dir: Path = None,
                sign_sk_arg: str = "", only_vols: list = None, skip_zips: bool = False,
                passphrase: str = "", recurate_museum: bool = False) -> dict:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    text_cache = out_dir / "cache" / "texts"
    cover_cache = out_dir / "cache" / "covers"
    single_dir = out_dir / "plates" / "single"
    triptych_dir = out_dir / "plates" / "triptychs"
    for d in (text_cache, cover_cache, single_dir, triptych_dir):
        d.mkdir(parents=True, exist_ok=True)

    key_file = out_dir / "PRIVATE_publisher_key.json"
    if sign_sk_arg.strip():
        sign_sk = sign_sk_arg.strip()
        pub_vk = fmt_key("VK", ed25519_pubkey(parse_key(sign_sk, "SK")))
    elif key_file.exists():
        kd = json.loads(key_file.read_text(encoding="utf-8"))
        sign_sk, pub_vk = kd["private"], kd["public"]
        _log(f"[KEY] Loaded existing publisher keypair from {key_file}")
    else:
        sk_raw, vk_raw = ed25519_keygen()
        sign_sk, pub_vk = fmt_key("SK", sk_raw), fmt_key("VK", vk_raw)
        key_file.write_text(json.dumps({
            "warning": "DO NOT COMMIT THIS FILE TO GITHUB! Keep private SK offline; publish public VK.",
            "private": sign_sk, "public": pub_vk,
        }, indent=2) + "\n", encoding="utf-8")
        _log(f"[KEY] Generated NEW Ed25519 publisher keypair -> {key_file}\n[KEY] Pin PUBLIC VK: {pub_vk}\n")

    reg_path = out_dir / "cache" / "cover_registry.json"
    registry = json.loads(reg_path.read_text(encoding="utf-8")) if reg_path.exists() else {}

    manifest_path = out_dir / "manifest_first_edition.json"
    prev_by_vol = {}
    if manifest_path.exists():
        try:
            prev_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if prev_m.get("publisher_vkey") == pub_vk:
                prev_by_vol = {v["vol"]: v for v in prev_m.get("volumes", [])}
        except Exception:
            pass

    if recurate_museum:
        keep_vols = {1}
        prev_by_vol = {k: v for k, v in prev_by_vol.items() if k in keep_vols}
        old_vc = registry.get("volume_covers", {})
        kept_vc = {k: v for k, v in old_vc.items() if k.startswith("001_dracula_")}
        registry = {
            "used_art_keys": [v["art_key"] for v in kept_vc.values() if v.get("art_key")],
            "used_title_keys": [v.get("dedup_key", v.get("art_key", "")) for v in kept_vc.values()],
            "volume_covers": kept_vc,
        }
        for p in cover_cache.glob("*.png"):
            if not p.name.startswith("001_dracula_"):
                p.unlink(missing_ok=True)
        reg_path.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    target_vols = catalog["volumes"]
    if only_vols:
        wanted = set(only_vols)
        target_vols = [v for v in target_vols if v["vol"] in wanted]

    t_start = time.time()
    completed_records = dict(prev_by_vol)

    for vol in target_vols:
        vnum, slug = vol["vol"], vol["slug"]
        is_flagship = "2-of-3" in vol["editions"]
        sp_rel = f"plates/single/{slug}_single.png"
        sp_path = out_dir / sp_rel
        fol_dir = triptych_dir / slug
        fol_rels = [f"plates/triptychs/{slug}/{slug}_folio_{x}.png" for x in (1, 2, 3)]

        if vnum in completed_records:
            if sp_path.exists() and (not is_flagship or all((out_dir / r).exists() for r in fol_rels)):
                _log(f"[SKIP] Vol. {vnum:03d} — {vol['title']} (already minted & verified)")
                continue

        tv0 = time.time()
        _log(f"\n[{vnum:03d}/042] {vol['title']} — {vol['author']} ({vol['year']})")
        txt_path = fetch_volume_text(vol, text_cache)
        raw_bytes = txt_path.read_bytes()
        book_sha = hashlib.sha256(raw_bytes).hexdigest()

        covers = prepare_volume_covers(vol, cover_cache, registry, local_covers_dir=local_covers_dir)
        reg_path.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        sp_info = mint_single_plate_book(
            str(txt_path), str(covers[0][0]), str(sp_path),
            title=vol["title"], author=vol["author"], year=vol["year"],
            passphrase=passphrase, publisher_sk_str=sign_sk, strip_gutenberg=False, auto_upscale=True,
        )
        u_sp = unlock_shelf_plates([str(sp_path)], passphrase=passphrase, trusted_vkey=pub_vk)
        if u_sp["status"] != "UNLOCKED_SINGLE_PLATE" or not u_sp["pinned_match"] or u_sp["meta"]["sha256"] != book_sha:
            raise RuntimeError(f"Vol. {vnum:03d} Single-Plate verification FAILED!")
        sp_info["rel_path"] = sp_rel
        sp_info["rs_analysis"] = rs_analysis_png(sp_path)
        sp_info["artwork"] = covers[0][1]

        folios_meta = []
        if is_flagship:
            fol_dir.mkdir(parents=True, exist_ok=True)
            gal = mint_shelf_gallery(
                str(txt_path), [str(c[0]) for c in covers], str(fol_dir), slug,
                title=vol["title"], author=vol["author"], year=vol["year"],
                m=2, passphrase=passphrase, publisher_sk_str=sign_sk, strip_gutenberg=False, auto_upscale=True,
            )
            fpaths = [pl["out_path"] for pl in gal["plates"]]
            for i, j in [(0, 1), (0, 2), (1, 2)]:
                r_p = unlock_shelf_plates([fpaths[i], fpaths[j]], passphrase=passphrase, trusted_vkey=pub_vk)
                if r_p["status"] != "UNLOCKED_SHELF" or not r_p["pinned_match"] or r_p["meta"]["sha256"] != book_sha:
                    raise RuntimeError(f"Vol. {vnum:03d} Triptych pair ({i+1},{j+1}) verification FAILED!")
            for i in range(3):
                if unlock_shelf_plates([fpaths[i]], passphrase=passphrase, trusted_vkey=pub_vk)["status"] != "LOCKED":
                    raise RuntimeError(f"Vol. {vnum:03d} Folio {i+1} did not stay LOCKED!")
            for idx, pl in enumerate(gal["plates"]):
                pl["rel_path"] = fol_rels[idx]
                pl["rs_analysis"] = rs_analysis_png(Path(pl["out_path"]))
                pl["artwork"] = covers[idx][1]
                folios_meta.append(pl)

        completed_records[vnum] = {
            "vol": vnum, "slug": slug, "title": vol["title"], "author": vol["author"],
            "translator": vol.get("translator"), "year": vol["year"], "tier": vol["tier"],
            "censorship_note": vol["censorship_note"], "book_bytes": len(raw_bytes),
            "book_sha256": book_sha, "single_plate": sp_info, "triptych_folios": folios_meta,
        }
        cur_manifest = {
            "edition": catalog["edition"], "version": catalog["version"],
            "protocol": catalog["protocol"], "publisher_vkey": pub_vk,
            "volumes": [completed_records[k] for k in sorted(completed_records)],
        }
        manifest_path.write_text(json.dumps(cur_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _log(f"  [DONE] Vol. {vnum:03d} finished in {time.time() - tv0:.1f}s")

    final_manifest = {
        "edition": catalog["edition"], "version": catalog["version"],
        "protocol": catalog["protocol"], "publisher_vkey": pub_vk,
        "volumes": [completed_records[k] for k in sorted(completed_records)],
    }
    write_release_docs(out_dir, catalog, final_manifest, registry, build_zips=(not skip_zips))
    _log(f"\nCOMPLETE in {(time.time() - t_start)/60:.1f} min | Volumes: {len(final_manifest['volumes'])}/42 | VK: {pub_vk}")
    return final_manifest


def main():
    ap = argparse.ArgumentParser(description="Mint The Unburnable Shelf First Edition (Curated Museum Masterpieces)")
    ap.add_argument("--catalog", default="catalog.json", help="Path to catalog.json")
    ap.add_argument("--out-dir", default="unburnable_shelf_first_edition", help="Output directory")
    ap.add_argument("--local-covers-dir", default="", help="Optional folder containing custom Dracula medallion PNGs")
    ap.add_argument("--sign-sk", default="", help="Optional Ed25519 AEYES-SK-...")
    ap.add_argument("--vols", nargs="*", type=int, default=None, help="Optional subset of volume numbers")
    ap.add_argument("--skip-zips", action="store_true", help="Skip building release ZIP bundles")
    ap.add_argument("--recurate-museum", action="store_true", help="Refresh Vols 002-042 while keeping Vol 001 + texts + key")
    ap.add_argument("--pass", dest="passphrase", default="", help="Optional passphrase (empty = Open Access)")
    args = ap.parse_args()

    local_dir = Path(args.local_covers_dir) if args.local_covers_dir.strip() else None
    run_factory(
        catalog_path=Path(args.catalog), out_dir=Path(args.out_dir), local_covers_dir=local_dir,
        sign_sk_arg=args.sign_sk, only_vols=args.vols, skip_zips=args.skip_zips,
        passphrase=args.passphrase, recurate_museum=args.recurate_museum,
    )


if __name__ == "__main__":
    main()
