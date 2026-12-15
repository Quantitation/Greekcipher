#!/usr/bin/env python3
"""
Greek Cipher 3 Kunci (revisi, versi grafis Tkinter) - ciphertext berupa KODE ANGKA ACAK.

Cara kerja:
  1. Ada 3 kunci. Tiap kunci diubah menjadi HEXCODE (byte UTF-8 -> hex),
     lalu disesuaikan dengan 24 nama huruf Yunani (tiap byte hex -> 1 nama).
  2. Satu karakter plaintext dipetakan ke 3 nama Yunani (satu per kunci),
     contoh "alpha-psi-eta". Urutan 24 nama pada tiap posisi diacak oleh
     hex kunci masing-masing; gabungan 3 hex mengacak penempatan karakter.
  3. Tiga nama itu diubah menjadi hexcode perantara (alpha=00 ... omega=17),
     contoh "alpha-psi-eta" -> "001606".
  4. REVISI: tiap hexcode (95 buah, unik) diberi satu NOMOR ACAK 4 digit
     (1000-9999) yang juga unik, dipilih tanpa pengembalian. Seed-nya berasal
     dari hex ketiga kunci, jadi kunci yang sama selalu memberi nomor yang sama.
  5. Ciphertext akhir = nomor acak tersebut, contoh "5821 3047 9162".
  6. Dekripsi butuh ketiga kunci yang sama dengan urutan yang sama.
"""

import hashlib
import random
import string
import tkinter as tk
from tkinter import ttk

GREEK_NAMES = [
    "alpha", "beta", "gamma", "delta", "epsilon", "zeta",
    "eta", "theta", "iota", "kappa", "lambda", "mu",
    "nu", "xi", "omicron", "pi", "rho", "sigma",
    "tau", "upsilon", "phi", "chi", "psi", "omega",
]
N = len(GREEK_NAMES)  # 24

CHARSET = string.ascii_letters + string.digits + string.punctuation + " "

TOKEN_SEP = "-"
WORD_SEP = " "
HEX_LEN = 6                    # hexcode perantara
NUM_MIN, NUM_MAX = 1000, 9999  # kode angka akhir (4 digit)
NUM_LEN = 4


def key_to_hex(key: str) -> str:
    """Ubah kunci menjadi hexcode (byte UTF-8 dalam hex)."""
    return key.encode("utf-8").hex().upper()


def hex_to_greek(hex_str: str) -> list:
    """Sesuaikan hexcode dengan nama Yunani: tiap byte hex -> satu nama."""
    return [GREEK_NAMES[int(hex_str[i:i + 2], 16) % N] for i in range(0, len(hex_str), 2)]


def greek_token_to_hex(token: str) -> str:
    """'alpha-psi-eta' -> '001606' (tiap nama = indeksnya dalam 2 digit hex)."""
    return "".join(f"{GREEK_NAMES.index(n):02X}" for n in token.split(TOKEN_SEP))


def _rng(text: str) -> random.Random:
    return random.Random(int(hashlib.sha256(text.encode()).hexdigest(), 16))


def _check_keys(keys):
    if len(keys) != 3:
        raise ValueError("Harus ada tepat 3 kunci.")
    if any(not k for k in keys):
        raise ValueError("Ketiga kunci tidak boleh kosong.")


def build_tables(keys):
    """
    Kembalikan (enc_greek, enc_hex, enc_num, dec_num):
      enc_greek : karakter -> token nama Yunani
      enc_hex   : karakter -> hexcode perantara
      enc_num   : karakter -> nomor acak 4 digit (ciphertext akhir)
      dec_num   : nomor acak -> karakter
    """
    _check_keys(keys)
    hexes = [key_to_hex(k) for k in keys]

    perms = []
    for h in hexes:
        names = GREEK_NAMES[:]
        _rng("perm:" + h).shuffle(names)
        perms.append(names)

    idxs = _rng("map:" + "|".join(hexes)).sample(range(N ** 3), len(CHARSET))

    enc_greek = {}
    for ch, idx in zip(CHARSET, idxs):
        d1, d2, d3 = idx // (N * N), (idx // N) % N, idx % N
        enc_greek[ch] = TOKEN_SEP.join((perms[0][d1], perms[1][d2], perms[2][d3]))

    enc_hex = {ch: greek_token_to_hex(t) for ch, t in enc_greek.items()}

    # REVISI: tiap hexcode diberi nomor acak 4 digit yang unik
    nums = _rng("num:" + "|".join(hexes)).sample(range(NUM_MIN, NUM_MAX + 1), len(CHARSET))
    enc_num = {ch: str(n) for ch, n in zip(CHARSET, nums)}
    dec_num = {n: ch for ch, n in enc_num.items()}

    assert len(set(enc_greek.values())) == len(CHARSET), "Ditemukan cipher duplikat!"
    assert len(set(enc_hex.values())) == len(CHARSET), "Ditemukan hex duplikat!"
    assert len(dec_num) == len(enc_num), "Ditemukan nomor duplikat!"
    return enc_greek, enc_hex, enc_num, dec_num


def encrypt(plaintext: str, keys) -> str:
    _, _, enc_num, _ = build_tables(keys)
    out = []
    for ch in plaintext:
        if ch not in enc_num:
            raise ValueError(
                f"Karakter {ch!r} tidak didukung. Gunakan huruf, angka, tanda baca ASCII, atau spasi."
            )
        out.append(enc_num[ch])
    return WORD_SEP.join(out)


def decrypt(ciphertext: str, keys) -> str:
    _, _, _, dec_num = build_tables(keys)
    compact = "".join(ciphertext.split())
    if len(compact) % NUM_LEN != 0:
        raise ValueError(f"Panjang kode harus kelipatan {NUM_LEN} digit.")
    out = []
    for i in range(0, len(compact), NUM_LEN):
        token = compact[i:i + NUM_LEN]
        if token not in dec_num:
            raise ValueError(f"Kode {token!r} tidak valid atau kunci salah.")
        out.append(dec_num[token])
    return "".join(out)


GLYPHS = "αβγδεζηθικλμνξοπρστυφχψω"
BLUE, NAVY, PAPER, AMBER = "#2f5da8", "#14315c", "#f4f6f9", "#f2b01e"


def glyphs(token):
    return "".join(GLYPHS[GREEK_NAMES.index(n)] for n in token.split(TOKEN_SEP))


def main():
    root = tk.Tk()
    root.title("Greek Alphabet Cryptography")
    root.geometry("900x650")
    root.configure(bg=BLUE)

    def label(parent, text):
        tk.Label(parent, text=text, bg=BLUE, fg="white", anchor="w").pack(fill="x", padx=12)

    def entry(text, **opt):
        e = tk.Entry(root, relief="flat", bg=PAPER, fg=NAVY, **opt)
        e.insert(0, text)
        e.pack(fill="x", padx=12, pady=(0, 6), ipady=4)
        return e

    keys = []
    for i, default in enumerate(("athena", "sparta", "olympus"), 1):
        label(root, f"Kunci {i}")
        keys.append(entry(default, show="*"))
    label(root, "Plaintext")
    plain = entry("Banyak nasi disini")
    label(root, "Ciphertext (kode angka)")
    cipher = entry("")
    buttons = tk.Frame(root, bg=BLUE)
    buttons.pack(fill="x", padx=12)
    status = tk.Label(root, bg=BLUE, fg="white", anchor="w")
    status.pack(fill="x", padx=12)

    tabs = ttk.Notebook(root)
    tabs.pack(fill="both", expand=True, padx=12, pady=8)

    def canvas_tab(title):
        frame = tk.Frame(tabs)
        canvas = tk.Canvas(frame, bg=NAVY, highlightthickness=0)
        bar = ttk.Scrollbar(frame, command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        canvas.pack(fill="both", expand=True)
        tabs.add(frame, text=title)
        return canvas

    tiles = canvas_tab("Huruf Yunani")
    table = canvas_tab("Tabel pemetaan")
    chart = canvas_tab("Distribusi huruf")

    def draw(text, enc_greek, enc_hex, enc_num):
        for c in (tiles, table, chart):
            c.delete("all")
            c.yview_moveto(0)
        for n, ch in enumerate(text):
            x, y = 10 + (n % 8) * 105, 10 + (n // 8) * 105
            tiles.create_rectangle(x, y, x + 100, y + 100, fill=PAPER, width=0)
            tiles.create_rectangle(x, y + 94, x + 100, y + 100, fill=AMBER, width=0)
            tiles.create_text(x + 50, y + 18, text="spasi" if ch == " " else ch, fill=NAVY)
            tiles.create_text(x + 50, y + 42, text=glyphs(enc_greek[ch]), fill=BLUE, font=("Times", 24))
            tiles.create_text(x + 50, y + 64, text=enc_hex[ch], fill=NAVY, font=("Courier", 9))
            tiles.create_text(x + 50, y + 82, text=enc_num[ch], fill=NAVY, font=("Courier", 13, "bold"))
        for n, ch in enumerate(CHARSET):
            row = f"{'SPASI' if ch == ' ' else ch:<6} {enc_greek[ch]:<26} {glyphs(enc_greek[ch])}  {enc_hex[ch]}  {enc_num[ch]}"
            table.create_text(12, 14 + n * 20, text=row, anchor="w", fill="white", font=("Courier", 11))
        firsts = [t.split(TOKEN_SEP)[0] for t in enc_greek.values()]
        counts = [firsts.count(name) for name in GREEK_NAMES]
        for n, (name, total) in enumerate(zip(GREEK_NAMES, counts)):
            y = 10 + n * 22
            end = 120 + total * 500 / max(counts)
            chart.create_text(12, y + 8, text=f"{GLYPHS[n]} {name}", anchor="w", fill="white")
            chart.create_rectangle(120, y, end, y + 16, fill=AMBER, width=0)
            chart.create_text(end + 8, y + 8, text=total, anchor="w", fill="white")
        for c in (tiles, table, chart):
            c.configure(scrollregion=c.bbox("all"))

    def run(mode):
        values = [k.get() for k in keys]
        try:
            enc_greek, enc_hex, enc_num, _ = build_tables(values)
            if mode == "enc":
                text = plain.get()
                result = encrypt(text, values)
                cipher.delete(0, "end")
                cipher.insert(0, result)
                status.config(text="Enkripsi berhasil.")
            else:
                text = decrypt(cipher.get(), values)
                plain.delete(0, "end")
                plain.insert(0, text)
                status.config(text="Dekripsi berhasil.")
            draw(text, enc_greek, enc_hex, enc_num)
        except ValueError as e:
            status.config(text=f"Error: {e}")

    for title, mode in (("Enkripsi", "enc"), ("Dekripsi", "dec")):
        tk.Button(buttons, text=title, bg=AMBER, fg=NAVY, relief="flat",
                  command=lambda m=mode: run(m)).pack(side="left", padx=(0, 8), ipadx=14)

    run("enc")
    root.mainloop()


if __name__ == "__main__":
    main()
