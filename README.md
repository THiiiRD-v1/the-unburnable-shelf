# The Unburnable Shelf

### 42 Banned & Challenged Public-Domain Classics Preserved Inside Lossless Museum Paintings — Readable 100% Offline in Your Browser or Pocket

[![Live Pocket Shelf PWA](https://img.shields.io/badge/Launch%20Pocket%20Shelf-100%25%20Offline%20PWA-d8b25a.svg)](https://thiiird-v1.github.io/the-unburnable-shelf/)
[![First Edition](https://img.shields.io/badge/First%20Edition-42%20Volumes%20%C2%B7%2072%20Plates-a374ff.svg)](https://github.com/THiiiRD-v1/the-unburnable-shelf/releases/latest)
[![Core Protocol: ei-eyes-ex](https://img.shields.io/badge/Core%20Protocol-%2Fe%C9%AA%2Feyes%2F%E2%88%83!%20v4.5.3-6366f1.svg)](https://github.com/THiiiRD-v1/ei-eyes-ex)
[![Stealth Audit](https://img.shields.io/badge/Blind%20RS--Analysis-1.34%25%20Mean%20%7Cp%7C-3ad29f.svg)](docs/AUDIT_REPORT.md)
[![PSNR](https://img.shields.io/badge/Visual%20Fidelity-55.54%20dB%20Mean%20PSNR-2563eb.svg)](docs/AUDIT_REPORT.md)
[![Security Suite](https://img.shields.io/badge/v4.4%20Security%20Tests-27%2F27%20PASS%20(python%20--O)-16a34a.svg)](tests/test_v44_security.py)
[![License: MIT](https://img.shields.io/badge/Code-MIT-yellow.svg)](LICENSE)
[![Art & Texts: PD/CC0](https://img.shields.io/badge/Books%20%26%20Art-Public%20Domain%20%2F%20CC0-lightgrey.svg)](docs/ARTWORK_CREDITS.md)

> **Joseph B. Tufano** (`THiiiRD-v1`) · Built on the **[`/eɪ/eyes/∃!` (`ei-eyes-ex`)](https://github.com/THiiiRD-v1/ei-eyes-ex)** (*For A(eye)s Only*) open cryptographic pixel-vault protocol · First Edition `v1.0.3` (December 2026)

<p align="center">
  <a href="https://thiiird-v1.github.io/the-unburnable-shelf/">
    <img src="assets/unburnable_shelf_hero.png" alt="The Unburnable Shelf — First Edition v1.0.0: 42 Banned & Challenged Public-Domain Classics Inside 72 Lossless Museum Paintings" width="100%"/>
  </a>
</p>

> [!WARNING]
> **Experimental / Pre-Independent-Audit Software & Lossless File Rule:** Built on [`/eɪ/eyes/∃!`](https://github.com/THiiiRD-v1/ei-eyes-ex) using standard cryptographic primitives, **but not yet independently audited by a third-party cryptographer.** Do **not** rely on hidden plates to protect personal safety in hostile environments (low classic blind RS-Analysis does not prove undetectability against modern trained ML detectors or side-by-side comparison with an untouched painting). **Always send and store plates as lossless `.png` files, never as photos or screenshots** — chat apps, resizers, and photo-cloud optimizers can silently destroy the book inside while the painting still looks normal. Keep offline copies of the plates and `index.html`.

---

## What Is The Unburnable Shelf?

**The Unburnable Shelf** is an open-source, zero-server preservation library and offline mobile e-reader that encodes **42 historically banned, burned, or challenged U.S. Public Domain books** directly into the pixels of lossless Public Domain / CC0 museum paintings.

- **Invisible to the Naked Eye & Blind Steganalysis:** Every book is encrypted, authenticated, and embedded using CSPRNG **LSB Matching (±1)** across museum oil paintings pre-screened through a clean-RS quality gate—achieving **`55.54 dB`** mean PSNR and **`1.34%`** mean blind Fridrich–Goljan–Du RS-Analysis across all 72 minted plates.
- **2-of-3 Mathematical Museum Triptychs (Flagship Volumes 001–010):** The top ten flagship works are split across **three distinct museum paintings** over **GF(256) Shamir Secret Sharing (`0x11B`)**. Any **2 of the 3** paintings reconstruct the entire novel bit-for-bit; lose, block, or delete any one painting and not a single word is lost. Inspect any single painting alone and mathematically **zero content bits** of the book exist inside it.
- **Installable Offline Mobile Pocket Reader (iPhone & Android, $0, Zero App Store):** Launch **[The Unburnable Pocket Shelf](https://thiiird-v1.github.io/the-unburnable-shelf/)** (`v4.4.4`) directly from GitHub Pages, tap **Add to Home Screen / Install App**, flip on **Airplane Mode**, and read your saved museum-painting bookshelf forever—powered by a **Pure-JS Raw PNG Decoder** that bypasses mobile `<canvas>` Display-P3 color-space conversion so every pixel LSB decodes bit-exact on both iOS and Android.
- **Cryptographically Signed & Fail-Closed (`v4.4`):** Every single-plate manifest (`ALB2`) and every triptych folio (`ASH2`) is signed with **RFC 8032 Ed25519** (with small-order point rejection). Pin the First Edition publisher key below (confirmed through an independent channel) to verify that the pinned key signed these exact bytes.

<p align="center">
  <img src="assets/how_it_works_triptych.png" alt="How a 2-of-3 Unburnable Museum Triptych Works: ALB2 Seal & Sign -> 3 ASH2 Lossless PNG Folios -> Offline Pure-JS Raw PNG Unlock" width="100%"/>
</p>

---

## First Edition Pinned Publisher Key (Verify Out-of-Band)

```text
AEYES-VK-406b3819906b9cd69f8a5a06ec8268172438fbc8938c1755af36cd25c1e44ce3
```

*(Built right into the **1-Tap "Pin 1st Ed. Key"** toggle inside the Pocket Shelf web/mobile app, and accepted via `--trusted-vkey` in `tools/unlock_card_v44.py`.)*

---

## Quick Start: Read Offline in 60 Seconds

### 1. Download the Lossless Plates (GitHub Releases `v1.0.0`)
Because lossless museum-grade PNGs are large binary files, the minted plates live in **[Releases → `v1.0.0`](https://github.com/THiiiRD-v1/the-unburnable-shelf/releases/latest)** as two uncompressed (`ZIP_STORED`) archives:
- **`Unburnable_Shelf_First_Edition_SinglePlates_001-042.zip`** — All **42** Single-Plate books (`ALB2`).
- **`Unburnable_Shelf_First_Edition_Flagship_Triptychs_001-010.zip`** — All **30** Flagship 2-of-3 Triptych folios (`ASH2`, 3 paintings per title).

> **Lossless Golden Rule:** Always save `.png` plates to your phone's **Files / Downloads** folder (avoid screenshots, SMS/WhatsApp forwarding, or photo-cloud lossy optimization) so the exact PNG pixel bytes remain untouched. You can verify every plate against [`docs/SHA256SUMS.txt`](docs/SHA256SUMS.txt).

### 2. Install & Read on Your Phone or Desktop (100% Offline)
1. Open **[https://thiiird-v1.github.io/the-unburnable-shelf/](https://thiiird-v1.github.io/the-unburnable-shelf/)** (or download `index.html` for a completely air-gapped local copy) — tap **Try 1-Tap Demo (#042 Sidereus Nuncius)** right away to watch a bundled lossless painting verify under the pinned First Edition Ed25519 key and open into Galileo's complete book in one click.
2. **Install as an offline app:**
   - **Android (Chrome):** Tap **Install App** in the header (or Chrome menu `⋮` → *Install app*).
   - **iPhone / iPad (Safari):** Tap **Share → Add to Home Screen**.
3. Turn on **Airplane Mode** if you want to verify zero network activity:
   - Go to **Audit → Run 14-Test v4.4 + Raw PNG Self-Test** (`14/14` live on-device verification).
   - Go to **Unlock**, tap **Pin 1st Ed. Key**, pick **1 Single-Plate PNG** (or **any 2 folios** of a 2-of-3 Triptych), and tap **Unlock & Verify Locally**.
   - Confirmed plates display **`VERIFIED (PINNED)`** + **`Raw PNG Exact`**, save automatically to your on-device **Pocket Shelf (`IndexedDB`)**, and open in the full-screen e-reader (**OLED Black**, **Obsidian Night**, **Warm Parchment**, **Crisp Paper**, clickable chapters, typeset italics, font scaling, and auto-saved reading progress).

### 3. Command-Line Verification (`Python 3.10+`, Zero Servers)

```bash
pip install -r requirements.txt

# Verify the full 27-test v4.4 security suite (passes even with Python's -O flag!)
python3 -O tests/test_v44_security.py

# Unlock & verify a Single-Plate book under the pinned First Edition publisher key
python3 -O tools/unlock_card_v44.py \
  plates/single/002_frankenstein_single.png \
  --trusted-vkey "AEYES-VK-406b3819906b9cd69f8a5a06ec8268172438fbc8938c1755af36cd25c1e44ce3"

# Unlock a 2-of-3 Flagship Triptych using ANY 2 of its 3 museum paintings
python3 -O tools/unlock_card_v44.py \
  plates/triptychs/009_areopagitica/009_areopagitica_folio_1.png \
  plates/triptychs/009_areopagitica/009_areopagitica_folio_3.png \
  --trusted-vkey "AEYES-VK-406b3819906b9cd69f8a5a06ec8268172438fbc8938c1755af36cd25c1e44ce3"
```

---

## First Edition Audit Highlights (`42 / 42` Volumes · `72` Plates)

| Metric | First Edition Result |
| :--- | :---: |
| **Volumes Minted & Verified** | **`42 / 42`** (`10` Flagship 2-of-3 + `32` Collector Single-Plates) |
| **Total Lossless PNG Plates** | **`72`** (`42` Single-Plates + `30` Flagship Folios) |
| **Curated Masterpiece Match Rate** | **`46 / 59`** museum covers (+ `3` original CC0 Dracula medallions) |
| **Mean Visual Fidelity (PSNR)** | **`55.54 dB`** (min `51.44 dB`) |
| **Mean Blind RS-Analysis `\|p\|`** | **`1.34%`** (max `4.70%` across all 72 plates) |
| **Cryptographic Self-Verification** | **`100% PASS`** (all 42 Single-Plates, all 30 Triptych pairs & all 30 `LOCKED` singletons) |
| **v4.4 Security Regression Suite** | **`27 / 27 PASS`** under `python3 -O` |

### Top 10 Flagship 2-of-3 Museum Triptychs

| Vol. | Title | Author (Year) | Triptych Paintings (Any 2 of 3 Unlock the Complete Book) |
| :---: | :--- | :--- | :--- |
| **001** | *Dracula* | Bram Stoker (1897) | 3 Original CC0 Collector Medallions (Castle Ruby · Demeter Sapphire · Journal Amethyst) |
| **002** | *Frankenstein* | Mary Shelley (1818) | Friedrich *Wanderer above the Sea of Fog* · *Wreck in the Sea of Ice* · Wright *The Alchemist* |
| **003** | *The Picture of Dorian Gray* | Oscar Wilde (1890) | Sorolla *Self-Portrait* · Fuseli *The Nightmare* · Redon *Vase of Flowers* |
| **004** | *We* | Yevgeny Zamyatin (1924) | Delaunay *Windows Open Simultaneously* · Géricault *Lions* · Rousseau *Tiger in a Tropical Storm* |
| **005** | *Ulysses* | James Joyce (1922) | Van Gogh *Starry Night Over the Rhone* · Turner *Ulysses Deriding Polyphemus* · Toulouse-Lautrec *At the Moulin Rouge* |
| **006** | *All Quiet on the Western Front* | Erich Maria Remarque (1929) | Vallotton *Verdun* · Yvon *Napoleon III* · Monet *Wild Poppies Near Argenteuil* |
| **007** | *Adventures of Huckleberry Finn* | Mark Twain (1884) | Cole *River in the Catskills* · Monet *San Giorgio Maggiore* · Hansen *Kronborg Castle* |
| **008** | *Leaves of Grass* | Walt Whitman (1855) | Durand *Kindred Spirits* · Van Gogh *The Starry Night* · Monet *Impression, Sunrise* |
| **009** | *Areopagitica* | John Milton (1644) | Vermeer *The Astronomer* · Raphael *The School of Athens* · Van Dyck *Head of Saint John* |
| **010** | *Lady Chatterley's Lover* | D. H. Lawrence (1928) | Rousseau *Fontainebleau* · Constable *The Hay Wain* · Millais *Ophelia* |

Volumes **011–042** span *The Age of Reason*, *The Call of the Wild*, *Uncle Tom's Cabin*, *The Communist Manifesto*, *The Prince*, *Candide*, *Civil Disobedience*, *Madame Bovary*, *Les Fleurs du mal*, *On Liberty*, *On the Origin of Species*, *Carmilla*, *A Doll's House*, *The Kama Sutra*, *The Yellow Wallpaper*, *The Awakening*, *The Jungle*, *The Great Gatsby*, *Orlando*, *The Well of Loneliness*, *A Farewell to Arms*, *The Decameron*, *Gulliver's Travels*, *A Vindication of the Rights of Woman*, *Narrative of the Life of Frederick Douglass*, *Alice's Adventures in Wonderland*, *The Souls of Black Folk*, *The Iron Heel*, *A Room of One's Own*, *As I Lay Dying*, *The Scarlet Letter*, and Volume **#042**, Galileo Galilei's *The Sidereal Messenger (Sidereus Nuncius)*. See [`docs/AUDIT_REPORT.md`](docs/AUDIT_REPORT.md) and [`docs/ARTWORK_CREDITS.md`](docs/ARTWORK_CREDITS.md) for the complete 72-plate catalog.

---

## Repository Layout

```text
the-unburnable-shelf/
├── index.html                    # v4.4.4 Offline Pocket Shelf PWA (served live by GitHub Pages)
├── manifest.webmanifest          # iOS & Android Home Screen install manifest
├── sw.js                         # Scope-isolated offline-first Service Worker (Airplane Mode + shared-origin safe)
├── icon-192.png                  # Obsidian & brushed-gold medallion app icon (192x192)
├── icon-512.png                  # High-resolution PWA app icon (512x512)
├── apple-touch-icon.png          # iOS Home Screen icon (180x180)
├── .nojekyll                     # Ensures GitHub Pages serves static PWA assets verbatim
├── catalog.json                  # Complete 42-volume curated First Edition catalog
├── assets/
│   ├── unburnable_shelf_hero.png # First Edition visual hero banner (README showcase)
│   └── how_it_works_triptych.png # 2-of-3 GF(256) Shamir + LSB ±1 architecture diagram
├── samples/
│   ├── 042_the_starry_messenger_single.png  # Live 1-tap demo plate (#042 Galileo's Sidereus Nuncius)
│   └── 001_dracula_folio_1..3.png           # Bonus 2-of-3 GF(256) Shamir triptych sample plates
├── docs/
│   ├── UNBURNABLE_SHELF_SPEC.md  # Cryptographic, Shamir, LSB ±1 & v4.4 security specification
│   ├── AUDIT_REPORT.md           # Full 42-volume / 72-plate PSNR & blind RS-Analysis audit
│   ├── ARTWORK_CREDITS.md        # Public Domain / CC0 provenance for every museum cover plate
│   └── SHA256SUMS.txt            # Verbatim SHA-256 checksums for all 72 lossless PNG plates
├── tools/
│   ├── aeyes_provenance.py       # Pure-Python RFC 8032 Ed25519, X25519, HKDF & LSB Matching (±1)
│   ├── aeyes_library.py          # Hardened ALB2 + ASH2 GF(256) Shamir encoder/decoder
│   ├── unlock_card_v44.py        # Standalone fail-closed v4.4 CLI unlocker & verifier
│   └── mint_first_edition.py     # Reproducible 42-volume curated museum factory
├── tests/
│   └── test_v44_security.py      # 27-test v4.4 security regression suite (python3 -O safe)
├── requirements.txt              # numpy, Pillow
├── LICENSE                       # MIT License (code) + Public Domain / CC0 content notice
└── README.md
```

---

## Parent Protocol & Full Toolkit (`/eɪ/eyes/∃!`)

**The Unburnable Shelf** is the flagship public-domain preservation library built on **[`/eɪ/eyes/∃!` (`ei-eyes-ex`)](https://github.com/THiiiRD-v1/ei-eyes-ex)** (`v4.5.3`). Visit the core protocol repository for:

- **[Live Offline APACK1 Studio](https://thiiird-v1.github.io/ei-eyes-ex/):** Pack and verify nested multi-file `.md`/`.json` directory trees with evolving Ed25519 hash chains directly in your browser (Pure-JS Raw PNG Read & Write, zero servers).
- **Full Cryptographic Suite (`57/57` `python3 -O` tests):** Multi-file `APACK1` bundles, whole-manifest signed Living Portraits (`AEYES_LP_V4.3`), Dual-Key Ghost Vaults (`AGV1` + lossy Dual-DCT `SURVIVOR`), GF(256) Shamir Books (`ALB2`/`ASH2`), and X25519 Elligator2 Dead Drops (`APK2`).
- **Documentation:** [Unified Open Wire Specification (`AEYES_SPEC.md`)](https://github.com/THiiiRD-v1/ei-eyes-ex/blob/main/docs/AEYES_SPEC.md) and the [7-Page Technical Operations Manual (PDF)](https://github.com/THiiiRD-v1/ei-eyes-ex/blob/main/docs/APACK1_Studio_Technical_Manual.pdf).

---

## License & Provenance

- **Software & Tools (`index.html`, `sw.js`, `tools/`, `tests/`):** Released under the **[MIT License](LICENSE)** — Copyright © 2026 Joseph B. Tufano (`THiiiRD-v1`).
- **Embedded Books:** Verified U.S. Public Domain works (1930 or earlier) with Project Gutenberg trademark headers/footers stripped.
- **Cover Artwork:** Public Domain / CC0 museum masterpieces via Wikimedia Commons (credited individually in [`docs/ARTWORK_CREDITS.md`](docs/ARTWORK_CREDITS.md)) plus three original CC0 Dracula collector medallions by Joseph B. Tufano (`THiiiRD-v1`).
