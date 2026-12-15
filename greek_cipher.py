#!/usr/bin/env python3
"""
Greek Cipher 3 Kunci (revisi) - ciphertext berupa KODE ANGKA ACAK.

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

import getpass
import hashlib
import random
import string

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


def show_keys(keys):
    _check_keys(keys)
    print("\nKunci -> Hexcode -> Nama Yunani")
    for i, k in enumerate(keys, 1):
        h = key_to_hex(k)
        print(f"  Kunci {i}: {'*' * len(k)}")
        print(f"    hex   : {h}")
        print(f"    yunani: {' '.join(hex_to_greek(h))}")


def show_table(keys):
    enc_greek, enc_hex, enc_num, _ = build_tables(keys)
    print("\nTabel pemetaan  (karakter -> nama Yunani -> hexcode -> kode angka)")
    for ch in CHARSET:
        print(f"  {'SPASI' if ch == ' ' else ch:>5} -> {enc_greek[ch]:<28} -> {enc_hex[ch]} -> {enc_num[ch]}")


def ask_keys():
    """Minta 3 kunci. Input disembunyikan (tidak tampil di layar saat diketik)."""
    return [getpass.getpass(f"Kunci {i} (tersembunyi): ") for i in (1, 2, 3)]


def main():
    active_keys = None

    def need_keys():
        print("Belum ada kunci. Lakukan Enkripsi (menu 1) dulu untuk memasukkan kunci.")

    while True:
        print("\n=== GREEK CIPHER - KODE ANGKA (3 KUNCI) ===")
        print("1. Enkripsi (input kunci)")
        print("2. Dekripsi")
        print("3. Lihat kunci (hexcode & nama Yunani)")
        print("4. Lihat tabel pemetaan")
        print("5. Keluar")
        pilih = input("Pilih menu (1-5): ").strip()

        try:
            if pilih == "1":
                active_keys = ask_keys()
                teks = input("Plaintext     : ")
                print("\nCiphertext (kode angka):\n" + encrypt(teks, active_keys))
            elif pilih == "2":
                if active_keys is None:
                    need_keys()
                else:
                    teks = input("Ciphertext (kode angka): ")
                    print("\nPlaintext:\n" + decrypt(teks, active_keys))
            elif pilih == "3":
                show_keys(active_keys) if active_keys else need_keys()
            elif pilih == "4":
                show_table(active_keys) if active_keys else need_keys()
            elif pilih == "5":
                print("Sampai jumpa!")
                break
            else:
                print("Pilihan tidak valid.")
        except ValueError as e:
            print(f"Error: {e}")


if __name__ == "__main__":
    main()
