#!/usr/bin/env python3
"""Generate PromptVeil brand raster/vector assets from the official logo.

Source of truth: C:\\Users\\adity\\Downloads\\my-new-logo-promptveil.png (1024x1024 RGBA).
The geometry below was traced from that file's alpha/color contours (logo spans
x=209..814, y=245..778 in the source), dropping its corner watermark and wall
background. Colors are sampled from the same PNG: white #FFFFFF, black #111111,
purple #7A22E2.

Outputs:
  - extension icons 16/32/48/128 + logo-128 (transparent, square, logo at 94% width)
  - embedded capsule logo data URI in extension/src/content.js (48 px PNG)
  - website favicons: favicon.svg, favicon.ico, favicon-16x16.png, favicon-32x32.png
"""
from __future__ import annotations

import argparse
import base64
import io
import math
import re
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = Path(r"C:\Users\adity\Downloads\my-new-logo-promptveil.png")
EXT_ICONS = ROOT / "products" / "browser-guard" / "browser" / "extension" / "src" / "icons"
CONTENT_JS = ROOT / "products" / "browser-guard" / "browser" / "extension" / "src" / "content.js"
PUBLIC = ROOT / "public"

# Source coordinate space: 1024x1024 canvas, logo centred at (511.5, 511.5).
VIEW_OFFSET = 191.5
VIEW_SIZE = 640.0

WHITE = (255, 255, 255, 255)
BLACK = (17, 17, 17, 255)
PURPLE = (122, 34, 226, 255)

# Rounded hexagon: (entry tangent, sharp vertex, exit tangent) clockwise from top-left.
HEX_CORNERS = [
    ((329.8, 260.9), (339.0, 245.0), (361.0, 245.0)),   # top-left
    ((663.0, 245.0), (683.87, 245.0), (693.1, 260.9)),  # top-right
    ((812.2, 465.9), (820.04, 479.35), (810.3, 496.2)), # right
    ((655.1, 763.1), (646.48, 778.0), (626.0, 778.0)),  # bottom-right
    ((397.0, 778.0), (376.39, 778.0), (367.8, 763.1)),  # bottom-left
    ((212.0, 495.0), (202.9, 479.44), (210.8, 465.9)),  # left
]

BLACK_POLYGONS = [
    [(662, 284), (361, 284), (248, 479), (399, 739), (473, 739), (322, 479),
     (399, 348), (623, 348), (624, 351), (550, 478), (587, 543), (699, 350)],
    [(437, 414), (399, 478), (402, 486), (550, 739), (624, 739), (775, 479),
     (737, 415), (587, 674), (473, 480), (511, 414)],
]
PURPLE_POLYGON = [(511, 415), (474, 479), (512, 544), (586, 544)]


def _corner_arc(entry, vertex, exit_, steps=16):
    p1, v, p2 = (np.array(p, dtype=float) for p in (entry, vertex, exit_))
    u1, u2 = p1 - v, p2 - v
    l1, l2 = np.linalg.norm(u1), np.linalg.norm(u2)
    u1, u2 = u1 / l1, u2 / l2
    angle = math.acos(float(np.clip(np.dot(u1, u2), -1.0, 1.0)))
    radius = ((l1 + l2) / 2.0) * math.tan(angle / 2.0)
    bisector = (u1 + u2) / np.linalg.norm(u1 + u2)
    center = v + bisector * (radius / math.sin(angle / 2.0))
    a1 = math.atan2(p1[1] - center[1], p1[0] - center[0])
    a2 = math.atan2(p2[1] - center[1], p2[0] - center[0])
    delta = (a2 - a1 + math.pi) % (2.0 * math.pi) - math.pi
    return [
        (center[0] + radius * math.cos(a1 + delta * t / steps),
         center[1] + radius * math.sin(a1 + delta * t / steps))
        for t in range(steps + 1)
    ]


def hex_polygon(steps=16):
    pts = []
    for entry, vertex, exit_ in HEX_CORNERS:
        pts.extend(_corner_arc(entry, vertex, exit_, steps))
    return pts


def _premultiplied_resize(rgba: np.ndarray, size: int) -> Image.Image:
    arr = rgba.astype(np.float32)
    alpha = arr[..., 3:4] / 255.0
    pm = np.concatenate([arr[..., :3] * alpha, arr[..., 3:4]], axis=2)
    channels = [
        np.array(Image.fromarray(pm[..., c], mode="F").resize((size, size), Image.Resampling.LANCZOS))
        for c in range(4)
    ]
    out = np.stack(channels, axis=2)
    out_a = np.clip(out[..., 3:4], 0.0, 255.0)
    out_rgb = np.where(out_a > 0, out[..., :3] / np.maximum(out_a / 255.0, 1e-6), 0.0)
    res = np.concatenate([np.clip(out_rgb, 0.0, 255.0), out_a], axis=2)
    res[res[..., 3] < 1.0] = 0
    return Image.fromarray(np.round(res).astype(np.uint8), "RGBA")


def render_logo(size: int) -> Image.Image:
    ss = 8 if size <= 64 else 4
    big = size * ss
    scale = big / VIEW_SIZE

    def tx(points):
        return [((x - VIEW_OFFSET) * scale, (y - VIEW_OFFSET) * scale) for x, y in points]

    im = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(im)
    draw.polygon(tx(hex_polygon()), fill=WHITE)
    for poly in BLACK_POLYGONS:
        draw.polygon(tx(poly), fill=BLACK)
    draw.polygon(tx(PURPLE_POLYGON), fill=PURPLE)
    return _premultiplied_resize(np.array(im), size)


def _fmt(v: float) -> str:
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _arc_cubic(entry, vertex, exit_):
    p1, v, p2 = (np.array(p, dtype=float) for p in (entry, vertex, exit_))
    u1, u2 = p1 - v, p2 - v
    l1, l2 = np.linalg.norm(u1), np.linalg.norm(u2)
    u1, u2 = u1 / l1, u2 / l2
    angle = math.acos(float(np.clip(np.dot(u1, u2), -1.0, 1.0)))
    radius = ((l1 + l2) / 2.0) * math.tan(angle / 2.0)
    arc_angle = math.pi - angle
    handle = (4.0 / 3.0) * math.tan(arc_angle / 4.0) * radius
    c1 = p1 - u1 * handle
    c2 = p2 - u2 * handle
    return "C" + " ".join(_fmt(x) for x in (c1[0], c1[1], c2[0], c2[1], p2[0], p2[1]))


def build_svg() -> str:
    # Clockwise: start at the top-left corner's top tangent, then wrap corners 1..5, then close corner 0.
    exit0 = HEX_CORNERS[0][2]
    commands = [f"M{_fmt(exit0[0])} {_fmt(exit0[1])}"]
    for entry, vertex, exit_ in HEX_CORNERS[1:]:
        commands.append(f"L{_fmt(entry[0])} {_fmt(entry[1])}")
        commands.append(_arc_cubic(entry, vertex, exit_))
    entry0, vertex0, exit0 = HEX_CORNERS[0]
    commands.append(f"L{_fmt(entry0[0])} {_fmt(entry0[1])}")
    commands.append(_arc_cubic(entry0, vertex0, exit0))
    commands.append("Z")
    hex_path = " ".join(commands)
    black_path = " ".join(
        "M" + " L".join(f"{x} {y}" for x, y in poly) + " Z" for poly in BLACK_POLYGONS
    )
    purple_path = "M" + " L".join(f"{x} {y}" for x, y in PURPLE_POLYGON) + " Z"
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="191.5 191.5 640 640" role="img" aria-label="PromptVeil">\n'
        f'  <path fill="#ffffff" d="{hex_path}"/>\n'
        f'  <path fill="#111111" fill-rule="evenodd" d="{black_path}"/>\n'
        f'  <path fill="#7a22e2" d="{purple_path}"/>\n'
        "</svg>\n"
    )


def update_capsule_logo() -> int:
    logo = render_logo(48)
    buf = io.BytesIO()
    logo.save(buf, format="PNG", optimize=True)
    data_uri = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    text = CONTENT_JS.read_text(encoding="utf-8")
    pattern = re.compile(r"const CAPSULE_LOGO_SRC = 'data:image/png;base64,[^']*';")
    if not pattern.search(text):
        raise SystemExit("CAPSULE_LOGO_SRC marker not found in content.js")
    text = pattern.sub(lambda _: f"const CAPSULE_LOGO_SRC = '{data_uri}';", text, count=1)
    CONTENT_JS.write_text(text, encoding="utf-8", newline="\n")
    return len(buf.getvalue())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    args = parser.parse_args()
    if not args.source.exists():
        raise SystemExit(f"source logo not found: {args.source}")

    EXT_ICONS.mkdir(parents=True, exist_ok=True)
    PUBLIC.mkdir(parents=True, exist_ok=True)

    for size in (16, 32, 48, 128):
        target = EXT_ICONS / f"icon-{size}.png"
        render_logo(size).save(target, format="PNG", optimize=True)
        print(f"wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")
    logo_128 = EXT_ICONS / "logo-128.png"
    logo_128.write_bytes((EXT_ICONS / "icon-128.png").read_bytes())
    print(f"wrote {logo_128.relative_to(ROOT)} ({logo_128.stat().st_size} bytes)")

    capsule_bytes = update_capsule_logo()
    print(f"updated capsule data URI in {CONTENT_JS.relative_to(ROOT)} ({capsule_bytes} byte PNG)")

    svg_path = PUBLIC / "favicon.svg"
    svg_path.write_text(build_svg(), encoding="utf-8", newline="\n")
    print(f"wrote {svg_path.relative_to(ROOT)} ({svg_path.stat().st_size} bytes)")

    for size in (16, 32):
        target = PUBLIC / f"favicon-{size}x{size}.png"
        render_logo(size).save(target, format="PNG", optimize=True)
        print(f"wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")

    ico_path = PUBLIC / "favicon.ico"
    ico_base = render_logo(256)
    ico_base.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48)])
    print(f"wrote {ico_path.relative_to(ROOT)} ({ico_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
