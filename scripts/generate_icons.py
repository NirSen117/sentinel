"""Generate Sentinel brand PNG and multi-resolution ICO icons using Pillow."""
from __future__ import annotations
from pathlib import Path
from PIL import Image, ImageDraw


def draw_sentinel_icon(size: int = 256) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    s = size / 128.0

    # Rounded dark-navy badge background
    pad = int(2 * s)
    radius = int(24 * s)
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=radius,
        fill=(16, 27, 45, 255),
        outline=(38, 56, 78, 255),
        width=max(1, int(2 * s)),
    )

    # Shield polygon
    shield = [
        (64 * s, 16 * s),
        (106 * s, 32 * s),
        (106 * s, 62 * s),
        (97 * s, 86 * s),
        (82 * s, 103 * s),
        (64 * s, 114 * s),
        (46 * s, 103 * s),
        (31 * s, 86 * s),
        (22 * s, 62 * s),
        (22 * s, 32 * s),
    ]
    draw.polygon(shield, fill=(23, 43, 64, 255), outline=(34, 197, 94, 255))
    # Thicken shield border by drawing line loop
    draw.line(shield + [shield[0]], fill=(34, 197, 94, 255), width=max(2, int(6 * s)), joint="curve")

    # Checkmark inside shield
    check = [(47 * s, 64 * s), (59 * s, 76 * s), (83 * s, 49 * s)]
    draw.line(check, fill=(34, 197, 94, 255), width=max(2, int(8 * s)), joint="curve")
    return img


def main() -> None:
    assets_dir = Path(__file__).resolve().parents[1] / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    base = draw_sentinel_icon(256)
    base.save(assets_dir / "sentinel.png", format="PNG")
    base.save(
        assets_dir / "sentinel.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Generated {assets_dir / 'sentinel.png'} and {assets_dir / 'sentinel.ico'}")


if __name__ == "__main__":
    main()
