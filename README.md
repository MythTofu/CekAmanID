[readme_cekaman_id.md](https://github.com/user-attachments/files/35572701/readme_cekaman_id.md)
# CekAman.id

**CekAman.id** adalah sistem berbasis pengetahuan (*knowledge-based system*) yang dirancang sebagai alat bantu verifikasi mandiri untuk mendeteksi dini pola penipuan digital berbasis pesan singkat—seperti *phishing*, distribusi berkas aplikasi berbahaya (`.apk`), rekayasa sosial (*social engineering*), *quishing* QRIS, hingga tawaran investasi atau pinjaman daring ilegal.

---

## Fitur Utama

* **Pemindai Teks Pesan Otomatis:** Mengekstrak indikator ciri mencurigakan dari isi pesan SMS, WhatsApp, atau pesan langsung (*DM*) secara otomatis.
* **Pemindai Tautan / URL:** Memeriksa struktur domain, protokol keamanan, penggunaan pemendek tautan, serta indikasi pencatutan nama instansi atau merek resmi.
* **Pemindai Nomor Telepon / Pengirim:** Mengidentifikasi nomor layanan pelanggan resmi (*whitelist*), indikasi *spoofing* nomor call center, serta nomor luar negeri atau pribadi yang mencurigakan.
* **Mesin Inferensi Forward Chaining:** Menelusuri kombinasi indikator fakta (`G01–G12`) melalui kaidah produksi (`16` aturan) untuk menghasilkan kesimpulan tingkat risiko, kategori modus (`M01–M08`), penjelasan alasan kesimpulan, serta langkah mitigasi.
* **Pemrosesan Lokal (Client-Side):** Seluruh analisis berjalan sepenuhnya di peramban pengguna tanpa mengirimkan isi pesan ke server eksternal.
* **Ekspor & Berbagi Hasil:** Mendukung penyalinan ringkasan hasil, berbagi peringatan langsung ke WhatsApp, serta pencetakan ringkasan ke format PDF.

---

## Struktur Proyek

```text
cekaman-id/
├── index.html               # Halaman utama aplikasi & antarmuka konsultasi deteksi
├── basis-pengetahuan.html   # Halaman referensi 12 indikator fakta (G01–G12) dan 8 kategori modus (M01–M08)
├── style.css                # Lembar gaya antarmuka (responsive & print-ready)
├── script.js                # Mesin inferensi Forward Chaining, pemindai teks, URL, dan nomor telepon
└── README.md                # Dokumentasi repositori
```

---

## Cara Menjalankan

Karena aplikasi ini dibangun menggunakan HTML, CSS, dan JavaScript murni (*vanilla*) tanpa dependensi eksternal:

1. **Unduh atau klon repositori ini:**
   ```bash
   git clone https://github.com/username/cekaman-id.git
   ```
2. **Buka folder proyek** dan jalankan berkas `index.html` langsung melalui peramban web (*Chrome, Firefox, Edge, atau Safari*), atau gunakan ekstensi **Live Server** pada Visual Studio Code.

---

## Informasi Akademis

* **Program Studi:** Teknik Informatika
* **Institusi:** Universitas Indraprasta PGRI
* **Metode Penalaran:** Runut Maju (*Forward Chaining*)
