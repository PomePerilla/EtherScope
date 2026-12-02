"""Render the editable 32px Packet Meridian mark and its native icon sizes."""
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "desktop/src/assets/packet-meridian"
ICONS = ROOT / "desktop/src-tauri/icons"
FRAME = "M4 8H28V12H8V20H28V24H4Z"
POINT = "M18 14H22V18H18Z"
PALETTE = {
    "light": ("#0f62fe", "#4589ff", "#001d6c"),
    "dark": ("#4589ff", "#78a9ff", "#f4f4f4"),
    "mono": ("#161616", "#161616", "#161616"),
    "mono-inverse": ("#f4f4f4", "#f4f4f4", "#f4f4f4"),
}
SIZES = (16, 20, 24, 32, 48, 64, 128, 256)


def paths(theme):
    start, end, point = PALETTE[theme]
    return (
        '<defs><linearGradient id="frame" gradientUnits="userSpaceOnUse"'
        ' x1="4" y1="28" x2="28" y2="4">'
        f'<stop stop-color="{start}"/><stop offset="1" stop-color="{end}"/>'
        f'</linearGradient></defs><path fill="url(#frame)" d="{FRAME}"/>'
        f'<path fill="{point}" d="{POINT}"/>'
    )


def icon(side):
    """Rasterize the same paths on a Gray 100 desktop tile."""
    factor = 4
    side_art = side * factor
    colors = [bytes.fromhex(value[1:]) for value in PALETTE["dark"]]
    pixels = bytearray()
    for row in range(side_art):
        y = (row + 0.5) * 32 / side_art
        for col in range(side_art):
            x = (col + 0.5) * 32 / side_art
            if 18 <= x < 22 and 14 <= y < 18:
                pixels.extend(colors[2])
            elif 4 <= x < 28 and 8 <= y < 24 and (x < 8 or y < 12 or y >= 20):
                blend = min(1, max(0, (x - y + 24) / 48))
                pixels.extend(round(a + (b - a) * blend) for a, b in zip(colors[0], colors[1]))
            else:
                pixels.extend((22, 22, 22))
    return Image.frombytes("RGB", (side_art, side_art), bytes(pixels)).resize(
        (side, side), Image.Resampling.LANCZOS
    ).convert("RGBA")


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    for theme in PALETTE:
        (ASSETS / f"mark-{theme}.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            + paths(theme) + '</svg>\n', encoding="utf-8"
        )
    for theme, text in (("light", "#161616"), ("dark", "#f4f4f4")):
        (ASSETS / f"lockup-{theme}.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 228 48">'
            '<g transform="translate(8 8)">' + paths(theme) + '</g>'
            f'<text x="48" y="31" fill="{text}" font-family="IBM Plex Sans, sans-serif"'
            ' font-weight="600" font-size="20">Packet Meridian</text></svg>\n',
            encoding="utf-8",
        )
    images = [icon(side) for side in SIZES]
    images[-1].save(
        ICONS / "packet-meridian.ico", sizes=[(s, s) for s in SIZES],
        append_images=images[:-1],
    )
    images[-1].save(ICONS / "packet-meridian.png")
    with Image.open(ICONS / "packet-meridian.ico") as resource:
        assert set(resource.ico.sizes()) == {(s, s) for s in SIZES}


if __name__ == "__main__":
    main()
