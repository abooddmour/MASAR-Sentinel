# Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. All rights reserved. See LICENSE.
"""Build the README walkthrough GIF from the console screenshots that capture_console.py takes.

Every frame is a real screenshot of the running console. The only thing added is a caption bar.

    python tools/make_walkthrough.py console-capture docs/media/walkthrough.gif
"""

import argparse
import io
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent

# The story the README tells: the attack works, the twin refuses it, the ledger seals it, a rule opens an incident.
FRAMES = [
    ("range-range.png", "1  On the training range, ten attacks reach their objectives."),
    ("hardened-assurance.png", "2  The same attacks against the hardened edition are blocked and detected."),
    ("hardened-soc-ledger.png", "3  Every request and denial is sealed into a hash-chained ledger."),
    ("hardened-soc-incidents.png", "4  Detection rules turn the pattern into incidents, most severe first."),
    ("hardened-incident.png", "5  The analyst gets the evidence, likely benign causes and the rule's blind spot."),
]
WIDTH, HEIGHT, BAR = 1440, 900, 84
SCALE = 960 / WIDTH
BASALT, BONE, SAND = (16, 16, 18), (242, 242, 244), (167, 148, 255)


def load_font(size):
    """Use the console's own Atkinson face, unpacked from its WOFF2 with fontTools."""
    try:
        from fontTools.ttLib import TTFont
        font = TTFont(ROOT / "sentinel" / "static" / "fonts" / "atkinson-next.woff2")
        font.flavor = None
        buffer = io.BytesIO()
        font.save(buffer)
        buffer.seek(0)
        face = ImageFont.truetype(buffer, size)
        try:
            face.set_variation_by_axes([600])
        except (OSError, ValueError):
            pass
        return face
    except Exception:  # noqa: BLE001 - fall back to Pillow's own face rather than fail the build
        return ImageFont.load_default(size)


def frame(path, caption, font):
    shot = Image.open(path).convert("RGB")
    top = shot.crop((0, 0, WIDTH, min(HEIGHT, shot.height)))
    canvas = Image.new("RGB", (WIDTH, HEIGHT + BAR), BASALT)
    canvas.paste(top, (0, 0))
    draw = ImageDraw.Draw(canvas)
    draw.rectangle((0, HEIGHT, WIDTH, HEIGHT + 3), fill=SAND)
    draw.text((40, HEIGHT + BAR // 2 + 2), caption, font=font, fill=BONE, anchor="lm")
    return canvas.resize((round(WIDTH * SCALE), round((HEIGHT + BAR) * SCALE)), Image.LANCZOS)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("captures", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seconds", type=float, default=3.2)
    args = parser.parse_args()
    missing = [name for name, _ in FRAMES if not (args.captures / name).exists()]
    if missing:
        sys.exit("Missing screenshots: " + ", ".join(missing))
    font = load_font(30)
    frames = [frame(args.captures / name, caption, font) for name, caption in FRAMES]
    palette = [image.quantize(colors=255, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for image in frames]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    palette[0].save(args.output, save_all=True, append_images=palette[1:], duration=int(args.seconds * 1000),
                    loop=0, optimize=True, disposal=1)
    print(f"Walkthrough written to {args.output} ({args.output.stat().st_size // 1024} KiB, {len(frames)} frames)")


if __name__ == "__main__":
    main()
