# CekAman.id | Deteksi Dini Penipuan Digital

Sistem berbasis pengetahuan (*Knowledge-Based System*) menggunakan metode penalaran runut maju (**Forward Chaining**) untuk mendeteksi dini indikasi penipuan digital berbasis pesan singkat (SMS maupun aplikasi perpesanan), seperti *Malware Sniffing (.apk)*, *Phishing Website*, *Social Engineering*, dan *Scamming*.

🔗 **Live Demo:** [https://mythtofu.github.io/CekAmanID/](https://mythtofu.github.io/CekAmanID/)

---

## Fitur Utama
* **Mesin Inferensi Forward Chaining:** Mengevaluasi kombinasi fakta di dalam *Working Memory* menuju kesimpulan diagnosa secara transparan beserta jejak aturan yang terpicu (*fired rules*).
* **Pratinjau Interaktif & Contoh Kasus:** Dilengkapi simulasi kasus nyata (*Phishing Bank*, *Undangan .APK*, *Hadiah Fiktif*) untuk pengujian cepat.
* **100% Client-Side (Privasi Terjaga):** Seluruh proses pencocokan indikator berjalan secara lokal di peramban pengguna tanpa menyimpan data ke server eksternal.

## Struktur Basis Pengetahuan
* **Variabel Gejala (`G01–G08`):** Indikator ciri fisik pesan (pengirim asing, lampiran `.apk`, tautan mencurigakan, pencatutan instansi, permintaan OTP/PIN, kalimat intimidasi, tawaran hadiah fiktif, permintaan transfer awal).
* **Variabel Modus (`M01–M05`):**
  * `M01` — *Malware Sniffing* via berkas `.apk`
  * `M02` — *Phishing Website* pencurian kredensial
  * `M03` — *Social Engineering* (manipulasi psikologis)
  * `M04` — *Scamming* hadiah / lowongan fiktif
  * `M05` — Pesan aman / tidak terindikasi modus berbahaya
* **Kaidah Produksi (`R1–R10`):** 10 aturan logika `IF-THEN` yang memetakan kombinasi fakta ke kategori modus dan langkah mitigasi.

## Teknologi yang Digunakan
* **HTML5** (Semantik & Aksesibilitas)
* **CSS3** (Custom Properties, Grid/Flexbox, Responsive Design)
* **Vanilla JavaScript** (Mesin Inferensi *Forward Chaining* & Manipulasi DOM)
