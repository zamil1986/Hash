#!/usr/bin/env python3
"""
MD5 + Tanda Tangan Digital RSA (interaktif), sesuai alur presentasi
"Fungsi Hash & Tanda Tangan Digital" (Bab 1 hash, Bab 2 MD5, Bab 3 RSA).

Isi program:
  - MD5 ditulis sendiri (from scratch): padding, blok 512 bit, 4 putaran x 16 operasi,
    lalu dicocokkan dengan hashlib.md5 sebagai pembanding.
  - RSA ditulis sendiri: kunci dari p, q, e (acak, dari slide, atau input sendiri),
    tanda tangan S = h^d mod n, verifikasi h'' = S^e mod n dibandingkan MD5(M').
  - Hanya MD5 untuk hash dan RSA untuk tanda tangan, sesuai presentasi.

Cara pakai:
  python3 md5_rsa_signature_interaktif.py
  (butuh Python 3.8 ke atas, hanya library standar, tanpa pip install)

Catatan keamanan:
  - MD5 sudah tidak aman untuk tanda tangan (kolisi). Program ini untuk belajar.
  - RSA "polos" tanpa padding bisa dipalsukan. Private key disimpan tanpa password.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import struct
from math import gcd
from pathlib import Path

FOLDER_KUNCI = "kunci"
FILE_SIGNATURE = "tanda_tangan.sig"
E_UMUM = 65537

# Parameter yang dipakai pada slide
P_SLIDE, Q_SLIDE, E_SLIDE = 73786976294838218827, 36893488147419171187, 65537  # studi kasus ABC
P_KECIL, Q_KECIL, E_KECIL = 61, 53, 17                                           # contoh kecil


class Keluar(Exception):
    """Dipakai untuk keluar dari program (Ctrl+C, Ctrl+D, atau input habis)."""


# ======================================================================
# Helper input
# ======================================================================

def tanya(prompt: str, default: str | None = None) -> str:
    teks = f"{prompt} [{default}]: " if default is not None else f"{prompt}: "
    try:
        jawab = input(teks).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise Keluar
    if jawab == "" and default is not None:
        return default
    return jawab


def tanya_int(prompt: str, default: int | None = None) -> int | None:
    """Minta bilangan bulat positif. Kembalikan None jika input bukan bilangan."""
    jawab = tanya(prompt, None if default is None else str(default))
    try:
        nilai = int(jawab)
    except ValueError:
        print(f"  '{jawab}' bukan bilangan bulat.")
        return None
    if nilai <= 0:
        print("  Bilangan harus positif.")
        return None
    return nilai


def pilih(judul: str, opsi: dict[str, str], default: str) -> str:
    print(judul)
    for kode, label in opsi.items():
        print(f"  {kode}) {label}")
    while True:
        jawab = tanya("Pilihan", default)
        if jawab in opsi:
            return jawab
        print("  Pilihan tidak valid, coba lagi.")


def ambil_pesan(aksi: str) -> bytes | None:
    """Minta pesan: ketik teks atau baca file. None jika gagal."""
    sumber = pilih(f"Pesan yang akan {aksi}:", {"1": "Ketik teks", "2": "Dari file"}, "1")
    if sumber == "1":
        return tanya("Ketik pesan").encode("utf-8")
    path = tanya("Path file")
    try:
        return Path(path).read_bytes()
    except OSError as err:
        print(f"  Gagal membaca file: {err}")
        return None


def potong(teks: str, panjang: int = 64) -> str:
    return teks if len(teks) <= panjang else f"{teks[:panjang]}... ({len(teks)} karakter)"


# ======================================================================
# BAB 1 - Hash umum
# ======================================================================

def hash_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def hash_file(path: str, ukuran_blok: int = 65536) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        while blok := f.read(ukuran_blok):
            h.update(blok)
    return h.hexdigest()


def beda_bit(hex_a: str, hex_b: str) -> int:
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")


def menu_hash_teks() -> None:
    teks = tanya("Ketik teks")
    h = hash_bytes(teks.encode("utf-8"))
    print(f"\nMD5 ({len(h) * 4} bit): {h}")


def menu_hash_file() -> None:
    path = tanya("Path file")
    try:
        h = hash_file(path)
    except OSError as err:
        print(f"  Gagal membaca file: {err}")
        return
    print(f"\nMD5 ({len(h) * 4} bit): {h}")


def menu_avalanche() -> None:
    print("Masukkan dua teks yang hampir sama (mis. ABC vs abc, atau K besar vs k kecil).")
    a = tanya("Teks pertama", "ABC")
    b = tanya("Teks kedua", "abc")
    ha = hash_bytes(a.encode("utf-8"))
    hb = hash_bytes(b.encode("utf-8"))
    print(f"\nMD5(teks 1): {ha}")
    print(f"MD5(teks 2): {hb}")
    if a == b:
        print("  Kedua teks identik, hash identik.")
    else:
        print(f"  -> {beda_bit(ha, hb)} dari {len(ha) * 4} bit berbeda (idealnya sekitar setengahnya)")


# ======================================================================
# BAB 2 - MD5 from scratch (dengan jejak seperti di slide)
# ======================================================================

MASK32 = 0xFFFFFFFF
MD5_AWAL = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
MD5_S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
MD5_T = [int(abs(math.sin(i + 1)) * 2 ** 32) & MASK32 for i in range(64)]  # T[i] = floor(2^32 |sin i|)


def rotl32(x: int, s: int) -> int:
    return ((x << s) | (x >> (32 - s))) & MASK32


def md5_padding(pesan: bytes) -> bytes:
    """Langkah 1 dan 2: bit padding (1 diikuti 0) sampai 448 mod 512, lalu panjang 64 bit."""
    k_bit = len(pesan) * 8
    data = pesan + b"\x80"
    data += b"\x00" * ((56 - len(data) % 64) % 64)
    return data + struct.pack("<Q", k_bit & 0xFFFFFFFFFFFFFFFF)


def md5_hitung(pesan: bytes) -> dict:
    """MD5 lengkap. Mengembalikan digest dan jejak (register per putaran, operasi 1)."""
    data = md5_padding(pesan)
    state = MD5_AWAL
    blok_log = []
    for off in range(0, len(data), 64):
        M = list(struct.unpack("<16I", data[off:off + 64]))
        a, b, c, d = state
        awal = state
        op1 = None
        per_putaran = []
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & d), i
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~d & MASK32)), (7 * i) % 16
            f &= MASK32
            jumlah = a + f + MD5_T[i] + M[g]
            geser = rotl32(jumlah & MASK32, MD5_S[i])
            baru_b = (b + geser) & MASK32
            if i == 0:
                op1 = (jumlah, jumlah & MASK32, geser, baru_b)
            a, d, c, b = d, c, b, baru_b
            if i % 16 == 15:
                per_putaran.append((a, b, c, d))
        state = tuple((x + y) & MASK32 for x, y in zip(awal, (a, b, c, d)))
        blok_log.append({"M": M, "awal": awal, "putaran": per_putaran, "akhir": state, "op1": op1})
    digest = struct.pack("<4I", *state).hex()
    return {"data": data, "blok": blok_log, "digest": digest, "k_bit": len(pesan) * 8}


def md5_rinci(pesan: bytes, maks_blok: int = 2) -> None:
    r = md5_hitung(pesan)
    data, k = r["data"], r["k_bit"]
    total = len(data) * 8
    pad = total - k - 64
    print(f"Pesan      : {pesan[:40]!r}{'...' if len(pesan) > 40 else ''}  ({len(pesan)} byte = {k} bit)")
    print(f"Langkah 1  : padding {pad} bit (satu bit '1' lalu {pad - 1} bit '0')")
    print(f"Langkah 2  : tambah panjang {k} dalam 64 bit (little-endian)")
    print(f"Total      : {total} bit = {len(data) // 64} blok 512 bit")
    print("Langkah 3  : A, B, C, D awal =", " ".join(f"{x:08X}" for x in MD5_AWAL))
    for no, blok in enumerate(r["blok"][:maks_blok], start=1):
        print(f"\n--- Blok {no} ---")
        mulai = (no - 1) * 64
        for baris in range(4):
            potong_byte = data[mulai + baris * 16: mulai + baris * 16 + 16]
            print(f"  byte {baris * 16:2d}: " + " ".join(f"{x:02X}" for x in potong_byte))
        print("  Word M[0..15] (little-endian):")
        for baris in range(0, 16, 4):
            print("    " + "  ".join(f"M[{j:2d}]={blok['M'][j]:08X}" for j in range(baris, baris + 4)))
        if blok["op1"]:
            jml, jml_mod, geser, baru_b = blok["op1"]
            print("  Operasi 1 dibedah:")
            print(f"    A + F + T[1] + M[0]       = {jml:X}")
            print(f"    mod 2^32                  = {jml_mod:08X}")
            print(f"    geser sirkular {MD5_S[0]} bit       = {geser:08X}")
            print(f"    + B  (= B baru)           = {baru_b:08X}")
        print("  Register A B C D:")
        print("    awal       :", " ".join(f"{x:08X}" for x in blok["awal"]))
        for nama, st in zip(("putaran 1 ", "putaran 2 ", "putaran 3 ", "putaran 4 "), blok["putaran"]):
            print(f"    {nama} :", " ".join(f"{x:08X}" for x in st))
        print("    + awal     :", " ".join(f"{x:08X}" for x in blok["akhir"]), " (mod 2^32)")
    if len(r["blok"]) > maks_blok:
        print(f"\n... {len(r['blok']) - maks_blok} blok lainnya tidak ditampilkan.")
    kata = struct.pack("<4I", *r["blok"][-1]["akhir"]).hex()
    print("\nDigest = byte tiap word dibalik, disambung:")
    print("  " + " ".join(kata[i:i + 8] for i in range(0, 32, 8)))
    print(f"  = {r['digest']}")
    cocok = r["digest"] == hashlib.md5(pesan).hexdigest()
    print(f"Cocok dengan hashlib.md5: {'ya' if cocok else 'TIDAK (ada bug!)'}")


def menu_md5_rinci() -> None:
    pesan = tanya("Ketik pesan", "ABC").encode("utf-8")
    print()
    md5_rinci(pesan)


# ======================================================================
# BAB 3 - RSA from scratch + MD5
# ======================================================================

def prima_mungkin(n: int, putaran: int = 40) -> bool:
    """Uji keprimaan Miller-Rabin (probabilistik)."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(putaran):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def buat_prima(bits: int) -> int:
    while True:
        kandidat = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if prima_mungkin(kandidat):
            return kandidat


def kunci_dari_pq(p: int, q: int, e: int) -> dict:
    """n = p*q, phi = (p-1)(q-1), d = e^-1 mod phi. Lempar ValueError bila parameter salah."""
    if p == q:
        raise ValueError("p dan q harus berbeda")
    for nama, v in (("p", p), ("q", q)):
        if not prima_mungkin(v):
            raise ValueError(f"{nama} = {v} bukan bilangan prima")
    phi = (p - 1) * (q - 1)
    if not (1 < e < phi):
        raise ValueError("e harus memenuhi 1 < e < phi(n)")
    if gcd(e, phi) != 1:
        raise ValueError(f"gcd(e, phi(n)) = {gcd(e, phi)}, harus 1 (coba e lain)")
    return {"p": p, "q": q, "n": p * q, "phi": phi, "e": e, "d": pow(e, -1, phi)}


def kunci_acak(bits: int = 1024) -> dict:
    while True:
        p, q = buat_prima(bits // 2), buat_prima(bits // 2)
        try:
            return kunci_dari_pq(p, q, E_UMUM)
        except ValueError:
            continue


def hash_md5_int(pesan: bytes, n: int) -> tuple[int, bool]:
    """Digest MD5 sebagai bilangan (big-endian). Bila h >= n, dipotong mod n (seperti kalkulator slide)."""
    h = int.from_bytes(hashlib.md5(pesan).digest(), "big")
    if h >= n:
        return h % n, True
    return h, False


def tanda_tangan_md5(k: dict, pesan: bytes) -> tuple[int, int, bool]:
    """S = h^d mod n. Kembalikan (h, S, h_dipotong)."""
    h, dipotong = hash_md5_int(pesan, k["n"])
    return h, pow(h, k["d"], k["n"]), dipotong


def verifikasi_md5(e: int, n: int, pesan: bytes, s: int) -> tuple[bool, int, int]:
    """h'' = S^e mod n dibandingkan h' = MD5(M'). Kembalikan (valid, h'', h')."""
    h_aksen, _ = hash_md5_int(pesan, n)
    h_ganda = pow(s, e, n)
    return h_ganda == h_aksen, h_ganda, h_aksen


def tampil_kunci(k: dict) -> None:
    if "p" in k:
        print(f"  p       = {k['p']}")
        print(f"  q       = {k['q']}")
    print(f"  n       = {k['n']}  ({k['n'].bit_length()} bit)")
    if "phi" in k:
        print(f"  phi(n)  = {k['phi']}")
    print(f"  e       = {k['e']}   (kunci publik: e, n)")
    if "d" in k:
        print(f"  d       = {k['d']}   (kunci privat: d, n, RAHASIA)")


def tampil_tanda_tangan(h: int, s: int, dipotong: bool) -> None:
    print(f"  h = MD5(M) sebagai bilangan = {h}")
    if dipotong:
        print("  (peringatan: n lebih kecil dari hash 128 bit, jadi h dipotong mod n; "
              "hanya untuk latihan, mudah bertabrakan)")
    print(f"  S = h^d mod n               = {s}")
    print(f"  S (heksa)                   = {s:x}")


def tampil_verifikasi(valid: bool, h_ganda: int, h_aksen: int) -> None:
    print(f"  h'' = S^e mod n  (dari tanda tangan) = {h_ganda:x}")
    print(f"  h'  = MD5(M')    (hitung ulang)      = {h_aksen:x}")
    if valid:
        print("  HASIL: SAH (h'' = h'). Pesan utuh dan dari pemilik kunci privat.")
    else:
        print("  HASIL: TIDAK SAH (h'' != h'). Pesan berubah, signature rusak, atau kunci tidak cocok.")


def menu_studi_kasus() -> None:
    print("Studi kasus slide: Alice menandatangani pesan, Bob memverifikasi.")
    print(f"Kunci memakai p, q, e dari slide (n 132 bit): e = {E_SLIDE}")
    asli = tanya("Pesan Alice", "ABC").encode("utf-8")
    diterima = tanya("Pesan yang sampai ke Bob (ubah untuk uji pemalsuan)", "abc").encode("utf-8")
    k = kunci_dari_pq(P_SLIDE, Q_SLIDE, E_SLIDE)
    print("\n[Kunci Alice]")
    tampil_kunci(k)
    print(f"\n[Alice] MD5({asli.decode(errors='replace')!r}) = {hashlib.md5(asli).hexdigest()}")
    h, s, dipotong = tanda_tangan_md5(k, asli)
    tampil_tanda_tangan(h, s, dipotong)
    print("\n[Bob] menerima pesan dan S, hanya memakai kunci publik (e, n)")
    print(f"  Pesan sampai: {diterima.decode(errors='replace')!r}")
    valid, hg, ha = verifikasi_md5(k["e"], k["n"], diterima, s)
    tampil_verifikasi(valid, hg, ha)
    if diterima != asli:
        print("\n[Pembanding] bila pesan sampai tidak diubah:")
        valid2, hg2, ha2 = verifikasi_md5(k["e"], k["n"], asli, s)
        tampil_verifikasi(valid2, hg2, ha2)


# ======================================================================
# Penyimpanan kunci (memori + file)
# ======================================================================

# private: dict kunci lengkap (p, q, n, phi, e, d) atau {"n","d","e"} bila dimuat dari file
# public : tuple (e, n) atau None
kunci = {"private": None, "public": None}


def tulis_rahasia(path: Path, data: bytes) -> None:
    """Tulis file rahasia dengan izin 600 (hanya pemilik) bila didukung OS."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def simpan_kunci(folder: str) -> None:
    try:
        base = Path(folder)
        base.mkdir(parents=True, exist_ok=True)
        k = kunci["private"]
        tulis_rahasia(base / "md5_private.json", json.dumps({"d": k["d"], "n": k["n"]}).encode())
        (base / "md5_public.json").write_text(json.dumps({"e": k["e"], "n": k["n"]}))
    except OSError as err:
        print(f"  Gagal menyimpan kunci: {err}")
        return
    print(f"Tersimpan di folder '{folder}': md5_private.json dan md5_public.json")
    print("  PERINGATAN: private key tidak dienkripsi. Jangan dibagikan; yang dibagikan hanya public key.")


def muat_kunci(folder: str) -> list[str]:
    base = Path(folder)
    dimuat: list[str] = []
    f_priv, f_pub = base / "md5_private.json", base / "md5_public.json"
    if f_priv.exists():
        data = json.loads(f_priv.read_text())
        n, d = int(data["n"]), int(data["d"])
        kunci["private"] = {"n": n, "d": d, "e": E_UMUM}
        kunci["public"] = (E_UMUM, n)
        dimuat += ["private key", "public key (e dianggap 65537)"]
    if f_pub.exists():
        data = json.loads(f_pub.read_text())
        kunci["public"] = (int(data["e"]), int(data["n"]))
        if "private key" in dimuat:
            kunci["private"]["e"] = int(data["e"])
            dimuat = ["private key", "public key"]
        else:
            dimuat.append("public key")
    return dimuat


def menu_buat_kunci() -> None:
    sumber = pilih(
        "Asal p, q, e:",
        {"1": "Acak (RSA 1024 bit, aman dipakai untuk eksperimen)",
         "2": "Studi kasus slide (p, q, e dari slide, n 132 bit)",
         "3": "Contoh kecil slide (p=61, q=53, e=17)",
         "4": "Ketik p, q, e sendiri"},
        "1",
    )
    try:
        if sumber == "1":
            print("Mencari dua bilangan prima 512 bit (beberapa detik) ...")
            k = kunci_acak(1024)
        elif sumber == "2":
            k = kunci_dari_pq(P_SLIDE, Q_SLIDE, E_SLIDE)
        elif sumber == "3":
            k = kunci_dari_pq(P_KECIL, Q_KECIL, E_KECIL)
        else:
            p = tanya_int("p (prima)")
            q = tanya_int("q (prima)") if p else None
            e = tanya_int("e", E_UMUM) if q else None
            if not (p and q and e):
                return
            k = kunci_dari_pq(p, q, e)
    except ValueError as err:
        print(f"  Parameter tidak valid: {err}")
        return
    kunci["private"] = k
    kunci["public"] = (k["e"], k["n"])
    print("Kunci dibuat dan aktif di memori:")
    tampil_kunci(k)
    if tanya("Simpan ke file? (y/n)", "y").lower().startswith("y"):
        simpan_kunci(tanya("Folder tujuan", FOLDER_KUNCI))


def menu_muat_kunci() -> None:
    folder = tanya("Folder kunci", FOLDER_KUNCI)
    try:
        dimuat = muat_kunci(folder)
    except (OSError, ValueError, KeyError, TypeError) as err:
        print(f"  Gagal memuat kunci: {err}")
        return
    if dimuat:
        print(f"Berhasil memuat: {', '.join(dimuat)}.")
    else:
        print(f"  Tidak ada file kunci di folder '{folder}'.")


# ======================================================================
# Tanda tangan dan verifikasi (memakai kunci aktif)
# ======================================================================

def menu_tanda_tangan() -> None:
    priv = kunci["private"]
    if priv is None:
        print("  Belum ada private key. Buat (menu 5) atau muat (menu 6) dulu.")
        return
    pesan = ambil_pesan("ditandatangani")
    if pesan is None:
        return
    print()
    print(f"MD5(M) = {hashlib.md5(pesan).hexdigest()}")
    h, s, dipotong = tanda_tangan_md5(priv, pesan)
    tampil_tanda_tangan(h, s, dipotong)
    sig_hex = f"{s:x}"
    path = tanya("Simpan signature ke file", FILE_SIGNATURE)
    try:
        Path(path).write_text(sig_hex + "\n")
    except OSError as err:
        print(f"  Gagal menyimpan signature: {err}")
        return
    print(f"Signature tersimpan di '{path}'.")


def menu_verifikasi() -> None:
    pub = kunci["public"]
    if pub is None:
        print("  Belum ada public key. Buat (menu 5) atau muat (menu 6) dulu.")
        return
    path = tanya("File signature", FILE_SIGNATURE)
    try:
        sig = int(Path(path).read_text().strip(), 16)
    except (OSError, ValueError) as err:
        print(f"  Signature tidak bisa dibaca: {err}")
        return
    print("Tip: pesan yang SAMA memberi hasil sah; ubah satu huruf untuk melihat penolakan.")
    pesan = ambil_pesan("diverifikasi")
    if pesan is None:
        return
    print()
    e, n = pub
    valid, hg, ha = verifikasi_md5(e, n, pesan, sig)
    tampil_verifikasi(valid, hg, ha)


# ======================================================================
# Program utama
# ======================================================================

MENU = {
    "1": ("Hash teks dengan MD5", menu_hash_teks),
    "2": ("Hash file dengan MD5", menu_hash_file),
    "3": ("MD5 rinci: padding, blok, 4 putaran (jejak seperti slide)", menu_md5_rinci),
    "4": ("Efek avalanche MD5 (ubah sedikit pesan, hash berubah banyak)", menu_avalanche),
    "5": ("Buat kunci RSA (dan simpan ke file)", menu_buat_kunci),
    "6": ("Muat kunci RSA dari file", menu_muat_kunci),
    "7": ("Tanda tangani pesan", menu_tanda_tangan),
    "8": ("Verifikasi tanda tangan", menu_verifikasi),
    "9": ("Studi kasus slide: Alice menandatangani, Bob memverifikasi", menu_studi_kasus),
    "0": ("Keluar", None),
}


def main() -> None:
    print("=" * 66)
    print(" MD5 + Tanda Tangan Digital RSA (interaktif)")
    print("=" * 66)
    try:
        while True:
            print()
            for kode, (label, _) in MENU.items():
                print(f"  {kode}) {label}")
            pilihan = tanya("Pilih menu")
            if pilihan == "0":
                break
            if pilihan not in MENU:
                print("  Menu tidak valid.")
                continue
            print()
            MENU[pilihan][1]()
    except Keluar:
        pass
    print("Sampai jumpa.")


if __name__ == "__main__":
    main()