# Aplikasi Web Tanda Tangan Digital Dokumen (SHA-256 + ECDSA)

Aplikasi web berbasis *client-side cryptography* untuk menjamin **Autentikasi**, **Integritas Data**, dan sifat **Nirsangkal (*Non-Repudiation*)** pada dokumen digital menggunakan fungsi *hash* **SHA-256** dan algoritma tanda tangan digital kurva eliptik **ECDSA (NIST P-256 / `secp256r1`)**.

- **Live Demo Aplikasi:** [https://ecdsa-doc-signer.vercel.app](https://ecdsa-doc-signer.vercel.app)
- **Video Demo (YouTube Unlisted):** [https://youtu.be/hpUiQnbmtY4?si=pBPEQj7t19FYTzXD](https://youtu.be/LINK_VIDEO_DEMO)  <!-- GANTI dengan tautan YouTube unlisted kalian -->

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
   - Membedakan penyebab kegagalan: dokumen dimodifikasi, tanda tangan milik dokumen lain, kunci publik salah (pemalsuan identitas), atau metadata berkas tanda tangan diubah.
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
2. **Pasang dependensi:**
   ```bash
   npm install
   ```
3. **Jalankan server pengembangan:**
   ```bash
   npm run dev
   ```
   Buka alamat yang ditampilkan terminal (bawaan: http://localhost:5173).
4. **Build untuk produksi (opsional):**
   ```bash
   npm run build
   npm run preview
   ```

> Web Crypto API hanya tersedia pada *secure context* (HTTPS atau `localhost`). Jika aplikasi dibuka melalui alamat IP lokal (misalnya `http://192.168.x.x`), fitur kriptografi tidak akan berjalan.

---

## Cara Penggunaan Singkat

1. **Manajemen Kunci:** isi nama pemilik, klik **Generate Key Pair**, unduh Private Key (`.jwk` atau `.pem`), lalu klik **Publikasikan Public Key ke Direktori**.
2. **Tanda Tangani (Alice):** unggah dokumen, muat Private Key, isi identitas, klik **Tanda Tangani Dokumen Sekarang**, lalu unduh berkas `.sig` atau `.json`.
3. **Verifikasi (Bob):** unggah dokumen yang diterima, berkas tanda tangan, dan pilih/unggah Public Key pengirim, lalu klik **Verifikasi Tanda Tangan Dokumen**.

## Format Berkas Tanda Tangan (v2.0)

Berkas `.sig`/`.json` berisi JSON dengan dua tanda tangan ECDSA P-256:

| Field | Isi |
|---|---|
| `signature` | Pasangan $(r, s)$ atas isi dokumen, $e = \text{SHA-256}(M)$ — format IEEE P1363 (32 byte + 32 byte) |
| `metadataSignature` | Tanda tangan atas manifest `version`, `algorithm`, `curve`, `documentName`, `documentHash`, `signer`, `timestamp`, `signerPublicKey` |
| `documentHash` | Digest SHA-256 dokumen (hex & Base64) |
| `signer`, `timestamp`, `signerPublicKey` | Identitas, stempel waktu, dan kunci publik $Q$ penandatangan |

Berkas format lama (v1.0, tanpa `metadataSignature`) tetap dapat diverifikasi, dengan peringatan bahwa metadatanya tidak dilindungi.

## Skenario Pengujian

| Skenario | Langkah | Hasil |
|---|---|---|
| 1. Normal | Dokumen asli + `.sig` asli + kunci publik Alice | **VALID** |
| 2. Manipulasi dokumen | Ubah 1 karakter/spasi pada dokumen (nama berkas tetap), verifikasi ulang | **TIDAK VALID** — hash berubah drastis |
| 3a. Kunci publik salah | Dokumen asli + `.sig` Alice + kunci publik Charlie | **TIDAK VALID** — pemalsuan identitas |
| 3b. Tanda tangan dokumen lain | Dokumen asli + `.sig` milik dokumen lain | **TIDAK VALID** — tanda tangan milik dokumen lain |

## Teknologi

React 19, Vite, Tailwind CSS, lucide-react, dan **Web Crypto API** (tanpa pustaka kriptografi pihak ketiga).