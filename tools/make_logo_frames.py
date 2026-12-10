#!/usr/bin/env python3
# gera assets/logo_frames.txt a partir da imagem do emblema (uso unico, requer Pillow).
# uso: python3 tools/make_logo_frames.py caminho/da/imagem.webp
import sys, math
from PIL import Image, ImageChops

RAMP = " .:-=+*#%@"   # do mais escuro ao mais claro
COLS = 84

def render(img, cols=COLS):
    w, h = img.size
    rows = max(1, int(round(cols * h / w * 0.5)))   # celula de terminal ~2:1
    small = img.resize((cols, rows), Image.LANCZOS)
    out = []
    for y in range(rows):
        line = []
        for x in range(cols):
            r, g, b = small.getpixel((x, y))
            v = max(0.0, (r - 70) / 185.0)          # ignora o fundo vinho escuro
            v = min(1.0, v) ** 0.8
            line.append(RAMP[min(len(RAMP) - 1, int(v * (len(RAMP) - 1) + 0.5))])
        out.append("".join(line).rstrip())
    return out

def flap(img, angle, pivot):
    """gira as duas asas em sentidos opostos em torno do ombro (corpo fica parado)."""
    w, h = img.size
    cx = pivot[0]
    left = img.copy(); left.paste((0, 0, 0), (cx, 0, w, h))
    right = img.copy(); right.paste((0, 0, 0), (0, 0, cx, h))
    l = left.rotate(angle, resample=Image.BICUBIC, center=pivot, fillcolor=(0, 0, 0))
    r = right.rotate(-angle, resample=Image.BICUBIC, center=pivot, fillcolor=(0, 0, 0))
    return ImageChops.lighter(l, r)

def dim(img, k=0.35):
    return img.point(lambda p: int(p * k))

def main(src):
    im = Image.open(src).convert("RGB")
    crop = im.crop((76, 107, 1363, 684))
    pivot = (crop.size[0] // 2, 300)               # ombro/corpo, centro da peca
    frames = [
        ("asas abertas", crop),
        ("asas subindo", flap(crop, 11, pivot)),
        ("asas fechando", flap(crop, -11, pivot)),
        ("asas descendo", flap(crop, 0, pivot)),
        ("piscando (fraco)", dim(crop)),
    ]
    out = []
    for name, f in frames:
        out.append("### " + name)
        out.extend(render(f))
    open("/home/user/teste/assets/logo_frames.txt", "w", encoding="utf-8").write("\n".join(out) + "\n")
    print("frames:", len(frames), "linhas:", len(out))

if __name__ == "__main__":
    main(sys.argv[1])
