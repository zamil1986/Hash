# MD5 + Tanda Tangan Digital RSA (Interaktif)

Program terminal berbahasa Indonesia untuk belajar **fungsi hash** dan **tanda tangan digital**. Alurnya mengikuti presentasi "Fungsi Hash & Tanda Tangan Digital": Bab 1 hash, Bab 2 MD5, Bab 3 RSA.

> ⚠️ **Hanya untuk belajar.** MD5 dan RSA tanpa padding tidak aman. Jangan dipakai untuk data atau dokumen sungguhan.

## Pengertian

| Istilah | Penjelasan |
|---|---|
| **Fungsi hash** | Fungsi yang mengubah data sepanjang apa pun menjadi "sidik jari" dengan panjang tetap. |
| **MD5** | Fungsi hash dengan keluaran 128 bit (32 karakter heksadesimal). Data diproses per blok 512 bit dalam 4 putaran × 16 operasi. |
| **Efek avalanche** | Perubahan kecil pada pesan membuat hash berubah banyak (idealnya sekitar setengah bitnya). |
| **RSA** | Kriptografi asimetris dengan dua kunci: **kunci privat** (rahasia) dan **kunci publik** (boleh dibagikan). |
| **Tanda tangan digital** | Hash pesan yang diproses dengan kunci privat, untuk membuktikan pesan tidak diubah dan berasal dari pemilik kunci. |

### Cara kerja

**Pembuatan kunci**

```
n      = p × q                 (p dan q bilangan prima berbeda)
phi(n) = (p − 1)(q − 1)
d      = e⁻¹ mod phi(n)        (syarat: gcd(e, phi(n)) = 1)

Kunci publik : (e, n)
Kunci privat : (d, n)
```

**Tanda tangan dan verifikasi**

```
Pengirim (Alice)                 Penerima (Bob)
----------------                 ---------------
h = MD5(M)                       h'  = MD5(M')        (M' = pesan yang diterima)
S = h^d mod n                    h'' = S^e mod n
kirim M dan S  ───────────────▶  SAH jika h'' = h'
```

Jika `n` lebih kecil dari hash (128 bit), hash dipotong dengan `mod n`. Ini hanya terjadi pada kunci latihan yang sangat kecil, dan program menampilkan peringatan.

## Persiapan

- Python 3.8 atau lebih baru
- Hanya memakai pustaka standar, **tidak perlu `pip install`**

```bash
git clone https://github.com/zamil1986/Hash.git
cd Hash
python3 hash.py
```

Di Windows, gunakan `python hash.py`.

## Cara Pemakaian

Setelah dijalankan, pilih nomor menu lalu tekan Enter. Nilai dalam kurung siku, misalnya `[1]`, adalah nilai bawaan jika Anda langsung menekan Enter.

| Menu | Fungsi |
|---|---|
| `1` | Hash teks dengan MD5 |
| `2` | Hash file dengan MD5 |
| `3` | MD5 rinci: padding, blok, word, dan register tiap putaran |
| `4` | Efek avalanche: bandingkan hash dua teks yang mirip |
| `5` | Buat kunci RSA (dan simpan ke file) |
| `6` | Muat kunci RSA dari folder |
| `7` | Tanda tangani pesan |
| `8` | Verifikasi tanda tangan |
| `9` | Studi kasus: Alice menandatangani, Bob memverifikasi |
| `0` | Keluar |

Tekan `Ctrl+C` atau `Ctrl+D` untuk keluar kapan saja.

### Coba cepat (tanpa menyiapkan apa pun)

- **Menu 9**, lalu tekan Enter dua kali. Alice menandatangani `ABC`, tetapi Bob menerima `abc`, sehingga hasilnya **TIDAK SAH**. Sebagai pembanding, pesan asli dinyatakan **SAH**.
- **Menu 3**, lalu tekan Enter. Anda melihat proses MD5 untuk `ABC`, dengan hasil `902fbdd2b1df0c4f70b4a5d23525e932`.

### Latihan: mendeteksi nilai yang diubah

`nilai_asli.txt` berisi `Nilai UAS: 90`, sedangkan `nilai_diubah.txt` berisi `Nilai UAS: 100`.

1. **Menu 5**: buat kunci (pilihan `1`, RSA 1024 bit), lalu simpan ke folder `kunci`. Kunci lama di folder itu akan tertimpa.
2. **Menu 7**: pilih `2` (dari file), ketik `nilai_asli.txt`, simpan signature ke `tanda_tangan.sig`.
3. **Menu 8**: pilih `tanda_tangan.sig`, lalu verifikasi file `nilai_asli.txt`. Hasilnya **SAH**.
4. **Menu 8** lagi: verifikasi file `nilai_diubah.txt`. Hasilnya **TIDAK SAH**.

Pada sesi berikutnya, gunakan **menu 6** untuk memuat kunci yang sudah disimpan.

> **Catatan:** `tanda_tangan.sig` bawaan repositori tidak cocok dengan `nilai_asli.txt` maupun `nilai_diubah.txt`. Jalankan langkah 2 terlebih dahulu sebelum memverifikasi.

### Pilihan pembuatan kunci (menu 5)

| Pilihan | Sumber p, q, e | Kegunaan |
|---|---|---|
| `1` | Acak, `n` sekitar 1024 bit, `e = 65537` | Eksperimen |
| `2` | Studi kasus presentasi, `n` 132 bit | Mencocokkan hitungan dengan slide |
| `3` | `p = 61`, `q = 53`, `e = 17` | Menghitung manual (hash dipotong `mod n`) |
| `4` | Diketik sendiri | Latihan |

## Struktur Proyek

```
.
├── hash.py              # Seluruh program
├── kunci/
│   ├── md5_private.json # Kunci privat: {"d": ..., "n": ...}
│   └── md5_public.json  # Kunci publik: {"e": ..., "n": ...}
├── nilai_asli.txt       # Contoh pesan asli
├── nilai_diubah.txt     # Contoh pesan yang dipalsukan
└── tanda_tangan.sig     # Signature dalam format heksadesimal
```

## Peta Kode (`hash.py`)

| Bagian | Fungsi utama |
|---|---|
| Helper input | `tanya`, `tanya_int`, `pilih`, `ambil_pesan` |
| Bab 1: hash umum | `hash_bytes`, `hash_file`, `beda_bit` |
| Bab 2: MD5 buatan sendiri | `md5_padding`, `md5_hitung`, `md5_rinci` |
| Bab 3: RSA | `prima_mungkin` (Miller-Rabin), `buat_prima`, `kunci_dari_pq`, `tanda_tangan_md5`, `verifikasi_md5` |
| Penyimpanan kunci | `simpan_kunci`, `muat_kunci` |
| Program utama | `MENU`, `main` |

MD5 buatan sendiri dipakai untuk menampilkan jejak perhitungan di menu 3, lalu hasilnya dicocokkan dengan `hashlib.md5`. Menu lain memakai `hashlib.md5` langsung.

Untuk menambah menu, buat fungsi `menu_...()` lalu daftarkan di kamus `MENU`.

## Keterbatasan Keamanan

- **MD5 rentan kolisi**: dua pesan berbeda dapat dibuat dengan hash yang sama. Sistem nyata memakai SHA-256 atau SHA-3.
- **RSA tanpa padding** dapat dipalsukan. Sistem nyata memakai RSA-PSS dengan kunci minimal 2048 bit.
- **Kunci privat disimpan tanpa password.** File dibuat dengan izin `600` jika sistem operasi mendukung.
- **Kunci di folder `kunci/` ikut tersimpan di repositori**, jadi anggap sebagai kunci contoh. Untuk kunci yang dibagikan ke orang lain, hanya `md5_public.json` yang boleh diberikan.
