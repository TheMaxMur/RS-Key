#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Check crate dependency layers and render the diagram for the book.

Every workspace member needs a tier and an architecture row. Runtime
dependencies must point down (R1), with no applet-to-applet edges (R2).
The applet band must match the enforcing ban in deny.toml.

Limits, so the row is not read as more than it is. Only `[dependencies]` count,
a `[target.'cfg(…)'.dependencies]` table included, since that is a runtime edge
like any other. A dev- or build-dependency is not (`cfbk-piv` KATs against
`sha2`, `cfbk-ec` builds comb tables from `p256`), and folding those in would
make the picture claim edges the firmware does not have — `deny.toml` does see
them, so an applet -> applet *dev*-dependency is caught there rather than here.
Only in-workspace names are drawn; a third-party dependency is `deny.toml`'s
and `cargo vet`'s business. And the bands are a claim about *layering*, not
about what links into a given image — which crates fall outside the default
image is read off `optional = true`, not decided here.
"""

import argparse
import base64
import collections
import math
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
LINK = "[Crate dependency diagram](https://docs.cfbkey.dev/images/crate-graph.svg)"
ALT_PAGE = ROOT / "docs/architecture.md"
DENY = ROOT / "deny.toml"

#: label, subtitle, CSS class, crates. Order is the architecture: every dependency
#: must point into a *later* band. Order inside a band is horizontal placement
#: only — nothing may depend sideways, so nothing reads it.
TIERS = [
    ("BINARIES", "device binaries", "binary", ["firmware", "firmware-ns", "cfbk-wipe"]),
    ("DISPLAY FLOW", "which screen is shown when — display build only", "wiring",
     ["cfbk-display"]),
    ("DEVICE WIRING", "which applets exist, and how a message reaches one", "wiring",
     ["cfbk-device"]),
    (
        "APPLETS",
        "one AID each — no applet names another",
        "applet",
        [
            "cfbk-fido",
            "cfbk-openpgp",
            "cfbk-piv",
            "cfbk-oath",
            "cfbk-otp",
            "cfbk-mgmt",
            "cfbk-rescue",
            "cfbk-vendor",
        ],
    ),
    (
        "SHARED RECORDS / UI",
        "a codec more than one applet reads",
        "shared",
        [
            "cfbk-phy",
            "cfbk-devconf",
            "cfbk-x509",
            "cfbk-store",
            "cfbk-led",
            "cfbk-ui",
            "cfbk-bip39",
            "cfbk-slip39",
            "cfbk-bench",
        ],
    ),
    ("TRANSPORTS / STORAGE", "CTAPHID and CCID framing, the flash filesystem", "shared",
     ["cfbk-usb", "cfbk-fs"]),
    ("APDU CORE", "parsing, TLV, status words, the Applet seams", "shared", ["cfbk-sdk"]),
    ("CRYPTO FACADE", "the one crate that names a primitive", "crypto", ["cfbk-crypto"]),
    ("ALGORITHMS", "reached by an allowlist, never by every applet", "algorithm",
     ["cfbk-rsa", "cfbk-ec", "cfbk-sha512", "cfbk-sha256", "cfbk-mldsa"]),
    ("SECRETS", "key-grade bytes that wipe themselves on every exit", "secret",
     ["cfbk-secret"]),
]

APPLET_LABEL = "APPLETS"
#: A row of `docs/architecture.md`'s per-crate table.
CRATE_ROW = re.compile(r"^\| `(firmware(?:-ns)?|cfbk-[a-z0-9]+)` \|", re.M)


def applet_tier():
    """Derived, so inserting a band above APPLETS cannot silently move R2."""
    return next(i for i, tier in enumerate(TIERS) if tier[0] == APPLET_LABEL)


def read_workspace():
    """(members, edges, firm) — in-workspace runtime `[dependencies]` as a graph.

    `firm` is what a default `cargo build` links: reachable from a flashable
    binary without crossing an `optional = true` edge. The display flow, the two
    mnemonic encoders and the benches are outside it, and the drawing has to say
    so or it claims an image it does not describe.
    """
    root = tomllib.loads((ROOT / "Cargo.toml").read_text())
    manifests = [
        tomllib.loads((ROOT / rel / "Cargo.toml").read_text())
        for rel in root["workspace"]["members"]
    ]
    names = {m["package"]["name"] for m in manifests}
    edges, always = set(), collections.defaultdict(set)
    for m in manifests:
        src = m["package"]["name"]
        tables = [m.get("dependencies", {})]
        tables += [t.get("dependencies", {}) for t in m.get("target", {}).values()]
        for table in tables:
            for dst, spec in table.items():
                if dst not in names:
                    continue
                edges.add((src, dst))
                if not (isinstance(spec, dict) and spec.get("optional")):
                    always[src].add(dst)
    firm, todo = set(TIERS[0][3]), list(TIERS[0][3])
    while todo:
        for dst in always[todo.pop()] - firm:
            firm.add(dst)
            todo.append(dst)
    return names, edges, firm


def rank(members):
    """crate -> (tier index, index within tier); raises on a roster mismatch."""
    placed = {}
    for ti, (label, _sub, _style, crates) in enumerate(TIERS):
        for ci, crate in enumerate(crates):
            if crate in placed:
                raise SystemExit(f"FAIL: {crate} is listed in two tiers ({label}).")
            placed[crate] = (ti, ci)
    missing = sorted(members - placed.keys())
    extra = sorted(placed.keys() - members)
    if missing:
        raise SystemExit(
            f"FAIL: workspace members absent from TIERS: {', '.join(missing)}.\n"
            "      A crate this file does not place is a crate the drawing omits."
        )
    if extra:
        raise SystemExit(f"FAIL: TIERS names that are not workspace members: {', '.join(extra)}.")
    return placed


def check_invariants(edges, placed):
    """R1 (strictly downward) and R2 (applet -> applet is zero).

    Band index only, so a same-tier edge fails too: `cfbk-fs -> cfbk-sdk` and
    `cfbk-display -> cfbk-device` are the two the tree has, and they are why those
    crates sit in bands of their own rather than sharing one.
    """
    tier = applet_tier()
    sideways = sorted(
        f"{a} -> {b}" for a, b in edges if placed[a][0] == tier and placed[b][0] == tier
    )
    # R2 first: an applet -> applet edge is a same-band edge, so R1 would catch
    # it and report the wrong rule. The specific message names deny.toml, which
    # is where the fix is.
    if sideways:
        raise SystemExit(
            "FAIL: applet -> applet edges (R2), which deny.toml also bans:\n      "
            + "\n      ".join(sideways)
        )
    upward = sorted(f"{a} -> {b}" for a, b in edges if placed[a][0] >= placed[b][0])
    if upward:
        raise SystemExit(
            "FAIL: these dependencies do not point strictly downward (R1):\n      "
            + "\n      ".join(upward)
        )


def check_deny_covers_the_applets():
    """Every applet the drawing shows must be one `cargo deny` also holds.

    The drawing asserting R2 is not the same as R2 being enforced: a ninth
    applet added to `TIERS` alone would be checked here for its manifest edges
    and by nothing at all for a dev-dependency or at build time.
    """
    banned = {entry["crate"] for entry in tomllib.loads(DENY.read_text())["bans"]["deny"]}
    loose = sorted(set(TIERS[applet_tier()][3]) - banned)
    if loose:
        raise SystemExit(
            f"FAIL: {DENY.name} does not ban {', '.join(loose)}.\n"
            "      An applet band member owes a `deny` entry naming its wrappers."
        )


def notes(members, edges, gated):
    """The annotations under the bands, as (plain, markup) chunks to wrap.

    Every one is a measurement, including the ones a reader would take on
    trust: the hand-written note this replaces said all seven applets build on
    `cfbk-crypto`, and `cfbk-mgmt` and `cfbk-vendor` do not.
    """
    applets = TIERS[applet_tier()][3]
    universal = [c for c in sorted(members) if all((a, c) in edges for a in applets)]
    sideways = sum(1 for a, b in edges if a in applets and b in applets)
    # Grouped by parent set: the two hash/PQC backends share one, and a reader
    # wants the allowlist, not four near-identical lines.
    reach = collections.defaultdict(list)
    for crate in TIERS[-1][3]:
        parents = tuple(sorted(a for a, b in edges if b == crate))
        if parents:
            reach[parents].append(crate)

    head = [
        (
            f"applet → applet: {sideways} edges — shared machinery moved below the tier instead.",
            f'applet → applet: <tspan class="notek">{sideways} edges</tspan> —'
            " shared machinery moved below the tier instead.",
        ),
        (
            f"All {len(applets)} applets build on {' · '.join(universal)}.",
            f"All {len(applets)} applets build on "
            + " · ".join(f'<tspan class="notek">{c}</tspan>' for c in universal)
            + ".",
        ),
    ]
    allow = [
        (
            f"{', '.join(crates)} ← {', '.join(parents)}",
            ", ".join(f'<tspan class="notek">{c}</tspan>' for c in crates)
            + f" ← {', '.join(parents)}",
        )
        for parents, crates in sorted(reach.items(), key=lambda kv: kv[1])
    ]
    mark = "† not linked by the default image: " + " · ".join(sorted(gated))
    return sideways, head, allow, [(mark, mark)]


# 11px in the chip's mono stack advances ~6.6px; the pad keeps the widest name
# ("cfbk-openpgp") off the rounded corners.
CHAR_W, CHIP_PAD, CHIP_H, CHIP_GAP = 6.6, 20.0, 28.0, 10.0
#: 11px bold with .5px letter-spacing, plus the gap before the subtitle.
TIER_CHAR_W, TIER_SUB_GAP = 8.0, 14
MIN_WIDTH, MARGIN = 780, 34


def esc(text):
    """Only the prose needs it — a Cargo package name is `[A-Za-z0-9_-]`."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def band_span(widths):
    return sum(widths) + CHIP_GAP * (len(widths) - 1)


def band_svg(y, band, widths, gated, width):
    """One tier: its label, its subtitle, and a centred run of chips."""
    label, sub, style, crates = band
    x = (width - band_span(widths)) / 2
    out = [
        f'  <text class="tier" x="{MARGIN}" y="{y:.0f}">{label}</text>',
        f'  <text class="sub2" x="{MARGIN + TIER_CHAR_W * len(label) + TIER_SUB_GAP:.0f}"'
        f' y="{y:.0f}">{esc(sub)}</text>',
    ]
    for crate, w in zip(crates, widths):
        out.append(
            f'  <rect x="{x:.1f}" y="{y + 8:.0f}" width="{w:.1f}" height="{CHIP_H:.0f}"'
            f' rx="7" class="{style}"/>'
        )
        mark = " †" if crate in gated else ""
        out.append(
            f'  <text class="node" x="{x + w / 2:.1f}" y="{y + 27:.0f}"'
            f' text-anchor="middle">{crate}{mark}</text>'
        )
        x += w + CHIP_GAP
    return out, y + 8 + CHIP_H


#: Characters of `.note` text that fit between the card's margins at 10.5px.
#: Under-measures the mono `notek` runs on purpose — a note that overflows the
#: card is the one defect a generated drawing can still ship.
NOTE_BUDGET = 108


def break_at_commas(plain, markup):
    """One `crates ← a, b, …` note too long for a line, broken after its commas.

    Only the allowlist grows with the workspace: every crate that takes a secret
    joins the bottom tier's parent list, so that list outruns the card first.
    """
    head_plain, _, rest = plain.partition(" ← ")
    head_markup = markup.partition(" ← ")[0]
    items = rest.split(", ")
    lines, cur_plain, cur = [], head_plain + " ←", head_markup + " ←"
    for i, item in enumerate(items):
        piece = item + ("," if i + 1 < len(items) else "")
        if len(cur_plain) + 1 + len(piece) > NOTE_BUDGET:
            lines.append(cur)
            cur_plain, cur = "  " + piece, "  " + piece
        else:
            cur_plain, cur = cur_plain + " " + piece, cur + " " + piece
    lines.append(cur)
    return lines


def wrap(chunks, sep):
    """Greedily pack (plain, markup) chunks into lines that fit the card."""
    lines, plain, markup = [], "", []
    for chunk_plain, chunk_markup in chunks:
        if len(chunk_plain) > NOTE_BUDGET and " ← " in chunk_plain:
            if markup:
                lines.append(sep.join(markup))
                plain, markup = "", []
            lines += break_at_commas(chunk_plain, chunk_markup)
            continue
        joined = chunk_plain if not markup else plain + sep + chunk_plain
        if markup and len(joined) > NOTE_BUDGET:
            lines.append(sep.join(markup))
            plain, markup = chunk_plain, [chunk_markup]
        else:
            plain, markup = joined, markup + [chunk_markup]
    if markup:
        lines.append(sep.join(markup))
    return lines


def render(members, edges, firm):
    gated = members - firm
    band_widths = [
        [CHIP_PAD + CHAR_W * len(crate) + (9 if crate in gated else 0) for crate in crates]
        for _, _, _, crates in TIERS
    ]
    width = max(MIN_WIDTH, math.ceil(max(map(band_span, band_widths)) + 2 * MARGIN))
    sideways, head, allow, mark = notes(members, edges, gated)
    bottom, n = TIERS[-1][0].lower(), len(TIERS[-1][3])
    desc = (
        f"Crate dependency layers: {len(members)} crates in {len(TIERS)} tiers, from the "
        f"{len(TIERS[0][3])} device binaries at the top, down through the "
        f"{len(TIERS[applet_tier()][3])} applets, to the {n} {bottom} "
        f"crate{'s' if n != 1 else ''} at the bottom. All {len(edges)} in-workspace "
        f"dependencies point strictly downward, and applet-to-applet edges number "
        f"{sideways}."
    )
    body, y = [], 134
    for i, (band, widths) in enumerate(zip(TIERS, band_widths)):
        rows, y = band_svg(y, band, widths, gated, width)
        body += rows
        if i + 1 < len(TIERS):
            body.append(
                f'  <path class="arw" d="M{width / 2:.0f} {y + 4:.0f} v14 m-5 -6 5 6 5 -6"/>'
            )
        y += 34
    note_y = y + 12
    note_lines = wrap(head, " ") + wrap(allow, "   ·   ") + wrap(mark, " ")
    height = note_y + 18 * len(note_lines) + 40
    svg = [
        "<!-- SPDX-License-Identifier: AGPL-3.0-only -->",
        "<!-- Copyright (C) 2026 cfb-Key contributors -->",
        "<!-- GENERATED by scripts/checks/crate_graph.py — do not edit; run the script. -->",
        f'<svg viewBox="0 0 {width} {height:.0f}" xmlns="http://www.w3.org/2000/svg" role="img"'
        ' aria-labelledby="ttl dsc"'
        ' font-family="Geist, system-ui, sans-serif">',
        '  <title id="ttl">cfb-Key crate dependency layers</title>',
        f'  <desc id="dsc">{esc(desc)}</desc>',
        "  <defs>",
        "    <style>",
        "      .paper{fill:#f8fbff;stroke:#dce4ed}",
        "      .binary,.wiring,.algorithm{fill:#fff;stroke:#cdd7e3}",
        "      .applet,.secret{fill:#eaf3ff;stroke:#87b4ec}",
        "      .shared,.crypto{fill:#e5f5f6;stroke:#82b7bd}",
        "      .h1{font-size:22px;font-weight:630;letter-spacing:-.7px;fill:#101a2b}",
        "      .sub{font-size:12.5px;fill:#455369}",
        "      .tier{font-size:11px;font-weight:600;fill:#0069e5;letter-spacing:.5px}",
        "      .node,.notek{font-family:'Geist Mono',ui-monospace,monospace;font-weight:600}",
        "      .node{font-size:11px;fill:#101a2b} .notek{fill:#0069e5}",
        "      .note,.sub2,.foot{font-size:10.5px;fill:#455369}",
        "      path{fill:none;stroke-linecap:round;stroke-linejoin:round}",
        "      .arw{stroke:#497cb6;stroke-width:1.55}",
        "      .mark{stroke:#0069e5;stroke-width:5} .rule{stroke:#dce4ed}",
        "      @media (prefers-color-scheme:dark){",
        "        .paper{fill:#202121;stroke:#393b3b}",
        "        .binary,.wiring,.algorithm{fill:#1b1c1c;stroke:#484c4e}",
        "        .applet,.secret{fill:#253441;stroke:#507799}",
        "        .shared,.crypto{fill:#203535;stroke:#4c7978}",
        "        .h1,.node{fill:#e7e8e5} .tier,.notek{fill:#8db9dc}",
        "        .sub,.note,.sub2,.foot{fill:#c5c9c6} .arw{stroke:#80abc9}",
        "        .mark{stroke:#8db9dc} .rule{stroke:#393b3b}",
        "      }",
        "    </style>",
        "  </defs>",
        f'  <rect x="1" y="1" width="{width - 2}" height="{height - 2:.0f}" rx="12"'
        ' class="paper" stroke-width="1.25"/>',
        "",
        '  <path class="mark" transform="translate(29 26) scale(.82)"'
        ' d="M9 4a12 12 0 0 0-2 16M20 4a12 12 0 0 0-2 16"/>',
        '  <text class="h1" x="61" y="44">Crate dependency layers</text>',
        f'  <text class="sub" x="{MARGIN}" y="68">{len(members)} crates · {len(edges)}'
        " in-workspace dependencies · every one points strictly downward</text>",
        f'  <text class="sub" x="{MARGIN}" y="88">each tier is host-tested (no_std) except'
        ' <tspan font-weight="700">firmware</tspan>, <tspan font-weight="700">firmware-ns</tspan>'
        ' and <tspan font-weight="700">cfbk-wipe</tspan>,'
        " which are thumbv8m-only</text>",
        f'  <path class="rule" d="M{MARGIN} 106H{width - MARGIN}'
        f' M{MARGIN} {note_y - 24:.0f}H{width - MARGIN}"/>',
        "",
    ]
    svg += body
    svg.append("")
    for i, line in enumerate(note_lines):
        svg.append(f'  <text class="note" x="{MARGIN}" y="{note_y + 18 * i:.0f}">{line}</text>')
    svg += [
        f'  <text class="foot" x="{MARGIN}" y="{height - 20:.0f}">Generated by'
        " scripts/checks/crate_graph.py from the workspace Cargo.toml manifests"
        ' (<tspan font-style="italic">[dependencies]</tspan> only).</text>',
        "</svg>",
        "",
    ]
    return "\n".join(svg), desc


def page_problems(members):
    page = ALT_PAGE.read_text()
    out = []
    if page.count(LINK) != 1:
        out.append(f"FAIL: {ALT_PAGE.relative_to(ROOT)} must link the crate diagram exactly once.")
    tabled = set(CRATE_ROW.findall(page))
    if members - tabled:
        out.append(
            f"FAIL: {ALT_PAGE.relative_to(ROOT)}'s crate table has no row for "
            f"{', '.join(sorted(members - tabled))}."
        )
    if tabled - members:
        out.append(
            f"FAIL: {ALT_PAGE.relative_to(ROOT)}'s crate table names "
            f"{', '.join(sorted(tabled - members))}, which is not a workspace member."
        )
    return out


def diagram():
    members, edges, firm = read_workspace()
    check_invariants(edges, rank(members))
    check_deny_covers_the_applets()
    problems = page_problems(members)
    if problems:
        raise SystemExit("\n".join(problems))
    return render(members, edges, firm)


def report(root, *, publish=True):
    """Embed the diagram so a standalone mdBook preview needs no side files."""
    if root.resolve() != ROOT.resolve():
        return ["crate diagram must come from the book's checkout"], ""
    svg, desc = diagram()
    data = base64.b64encode(svg.encode()).decode()
    return [], f"![{desc}](data:image/svg+xml;base64,{data})"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="check the graph without printing the SVG")
    args = ap.parse_args(argv)
    svg, desc = diagram()
    print(desc if args.check else svg, end="\n" if args.check else "")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
