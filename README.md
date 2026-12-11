# Aplikasi Web Tanda Tangan Digital Dokumen (SHA-256 + ECDSA)

## Identitas Kelompok

| NIM | Nama Anggota |
|---|---|
| 11S24035 | Immanuel Parasian Lumbantobing |
| 11S24020 | Ian Kurniawan Siahaan |
| 11S24045 | Thimoty Geraldino Sianipar |

---

Aplikasi web berbasis *client-side cryptography* untuk menjamin **Autentikasi**, **Integritas Data**, dan sifat **Nirsangkal (*Non-Repudiation*)** pada dokumen digital menggunakan fungsi *hash* **SHA-256** dan algoritma tanda tangan digital kurva eliptik **ECDSA (NIST P-256 / `secp256r1`)**.

- **Live Demo Aplikasi:** [https://ecdsa-doc-signer.vercel.app](https://ecdsa-doc-signer.vercel.app)
- **Video Demo (YouTube Unlisted):** [https://youtu.be/LINK_VIDEO_DEMO](https://youtu.be/LINK_VIDEO_DEMO)

---

## Arsitektur & Fitur Utama

1. **Manajemen Pasangan Kunci (*Key Pair Generator*)**
   - Membangkitkan pasangan kunci ECDSA kurva **NIST P-256 (`secp256r1`)** secara lokal di browser menggunakan **Web Crypto API (`window.crypto.subtle`)**.
   - Mengekspor kunci dalam format standar **JWK** dan **PEM (SPKI / PKCS#8)**.
   - Kunci privat ($d$) hanya diunduh secara lokal oleh pengguna dan **tidak pernah dikirim ke server**; kunci publik ($Q$) dipublikasikan ke direktori kunci publik di aplikasi.

2. **Penandatanganan Dokumen (*Document Signing* — Sisi Pengirim / Alice)**
   - Menghitung *message digest* **SHA-256** (256-bit) secara *client-side* dari berkas dokumen (`PDF`, `DOCX`, gambar, atau `TXT`).
   - Menghasilkan pasangan nilai tanda tangan $(r, s)$ dengan *ephemeral nonce* ($k$) berbasis CSPRNG bawaan browser serta mengekspor berkas tanda tangan terpisah (*detached signature*) berformat `.sig` atau `.json`.

3. **Verifikasi Dokumen (*Document Verification* — Sisi Penerima / Bob)**
   - Memvalidasi integritas *hash* SHA-256 dokumen dan kesamaan koordinat kurva ($v \equiv r \pmod n$) menggunakan kunci publik pengirim ($Q$).
   - Menampilkan status diagnostik **Integritas Data (SHA-256)**, **Autentikasi ECDSA**, serta perbandingan *hash* tercatat vs *hash* hitung ulang.

4. **Panel Inspeksi Kriptografi (Edukatif)**
   - Menampilkan secara transparan nilai mentah *Message Digest* SHA-256 (Hexadecimal & Base64), komponen tanda tangan $(r, s)$ 32-byte, dan koordinat titik kunci publik $Q(x, y)$.

---

## Instalasi & Menjalankan Secara Lokal

### Prasyarat Sistem

- **Node.js** versi 18.0 atau lebih baru
- **npm** (terpasang otomatis bersama Node.js)
- Browser modern yang mendukung Web Crypto API (Google Chrome, Microsoft Edge, Mozilla Firefox, atau Safari)

### Langkah-Langkah Menjalankan Proyek

1. **Clone repositori dan masuk ke direktori proyek:**

     ```bash
   git clone https://github.com/ifs24035/ecdsa-doc-signer.git
   cd ecdsa-doc-signer
   ```
2. **Pasang dependensi:** `npm install`
3. **Jalankan server pengembangan:** `npm run dev`, lalu buka http://localhost:5173
4. **Build produksi (opsional):** `npm run build && npm run preview`