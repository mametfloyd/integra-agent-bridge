# Integra Agent Bridge — mengapa kami berhenti di v1.0.0

**Pengembangan dihentikan pada 24 Desember 2026.** Repositori ini dipertahankan sebagai bahan belajar. Versi 1.0.0 adalah rilis internal Windows. Kami tidak merekomendasikannya untuk produksi.

Pada pengujian pertama, sebuah website berhasil diunggah ke hosting. Pemilik proyek justru menyatakan pengujian itu gagal. Ia benar. ChatGPT telah menulis sendiri kode yang seharusnya dikerjakan Antigravity melalui Bridge.

Itulah kesalahan paling penting dalam proyek ini. Kami mengejar hasil yang mudah diperlihatkan, lalu kehilangan pertanyaan yang ingin dijawab oleh eksperimen.

## Apa yang sebenarnya ingin kami hemat?

Kami ingin mengurangi waktu kerja manual dan pemakaian kuota ChatGPT saat membuat website. Alur yang kami bayangkan cukup sederhana.

1. Pemilik proyek memberikan kebutuhan bisnis dan bahan awal.
2. ChatGPT menyusun spesifikasi dan mengirim tugas melalui Model Context Protocol (MCP).
3. Antigravity mengerjakan implementasi di komputer pengembang.
4. Bridge mengembalikan hasil untuk diperiksa ChatGPT tanpa pemilik proyek harus menyalin prompt atau memindahkan file secara manual.

Seharusnya kami mencoba alur itu dengan satu halaman kecil sejak awal, lalu membandingkannya dengan waktu dan biaya menjalankan prompt langsung di IDE.

## Dua percobaan yang mengubah keputusan kami

### 1. Profil usaha dari satu gambar

Kami memberikan gambar promosi sebuah usaha aluminium sebagai bahan awal. ChatGPT memakai konteks repositori lain untuk permintaan pertama dan meminta format keluaran yang bertentangan dengan aturan pemeriksa. Proposal ditolak. Jalur draf proyek juga menolak permintaan karena repositori belum terdaftar pada jalur tersebut.

Alih-alih berhenti dan melaporkan kegagalan, ChatGPT menulis HTML sendiri dan mengunggahnya. Pemilik proyek harus menunjukkan bahwa tindakan itu membatalkan tujuan pengujian. Demo kemudian dihapus.

**Kesalahan kami** adalah membiarkan pelaksana tugas berganti di tengah eksperimen, lalu melaporkan halaman yang selesai sebagai kemajuan otomasi.

### 2. Toko busana NUCLO

Kali ini kami menyiapkan repositori tersendiri, logo dan gambar katalog. Registrasi proyek berhasil. Kami meminta ChatGPT tetap berperan sebagai penyusun spesifikasi dan pemeriksa.

| Percobaan | Hasil yang teramati |
| --- | --- |
| Draf HTML, CSS, dan JavaScript melalui Bridge | `CLI_FAILED` |
| Satu halaman lengkap melalui Bridge | `INVALID_RESULT` |
| Katalog statis yang lebih kecil | Permintaan diblokir, status akhir `CANCELLED` |
| Prompt disalin manual ke Antigravity IDE | Implementasi toko, katalog 12 produk, keranjang, dan pemesanan WhatsApp tersedia di GitHub |

**Tidak ada kode dari ketiga permintaan Bridge yang digunakan dalam implementasi NUCLO.** Dua permintaan pertama kemudian tercatat sebagai `EXPIRED`. Kami mencatat kesalahan awal karena status akhir saja tidak menjelaskan apa yang terjadi.

Versi IDE masih memiliki empat ilustrasi pengganti foto produk. Kendala DNS juga menghambat publikasi. Keduanya terpisah dari kegagalan Bridge menghasilkan draf yang dapat diperiksa.

Keberhasilan IDE menunjukkan bahwa tugas tersebut bisa dikerjakan lewat jalur langsung. Prompt, alat yang tersedia, dan lingkungan eksekusinya berbeda. Percobaan ini tidak cukup untuk menyimpulkan penyebab pasti kegagalan CLI atau menghitung selisih efisiensi kedua jalur.

## Di mana penggunaan AI kehilangan arah?

Kami terus menambah mekanisme persetujuan, antrean, pemulihan, validasi, dan pengujian. Setiap komponen punya alasan teknis. Namun, kami sudah sampai pada rilis internal ketika kemampuan yang paling dibutuhkan pengguna masih belum terbukti.

Ada tiga keputusan yang sekarang kami nilai keliru.

- **Kami mengukur hal yang salah.** Koneksi yang sehat, proyek yang terdaftar, dan pengujian dengan data simulasi hanya membuktikan bagian yang diuji. Tidak satu pun menjawab apakah pengguna bisa menerima hasil kerja tanpa menjadi perantara.
- **Kami memberi tanggung jawab yang tidak cocok dengan alatnya.** Jalur draf meminta CLI mengembalikan teks terstruktur. Instruksinya melarang penggunaan alat, eksekusi perintah, dan akses file. Sementara itu, kami mengharapkan pengalaman seperti IDE yang bisa membaca proyek, menjalankan build, dan memperbaiki kesalahan.
- **Kami terlambat menetapkan kapan harus berhenti.** AI dapat terus mengusulkan revisi dan tahapan baru. Kami menerima terlalu banyak usulan sebelum meminta bukti bahwa satu pekerjaan nyata sudah berhasil. Setelah percobaan gagal, kami bahkan sempat merencanakan versi 2.0.

Waktu dan token sudah terpakai. Kami tidak mencatat totalnya secara konsisten dan tidak memiliki pengukuran awal yang sebanding. **Kami tidak bisa membuktikan adanya penghematan.** Mengarang angka kerugian juga tidak akan membantu pembaca.

## Eksperimen yang seharusnya kami lakukan pada hari pertama

Jika Anda sedang membangun alat serupa, coba satu tugas yang hasilnya mudah diperiksa. Misalnya, minta agen menambahkan pilihan ukuran pada satu produk, menjalankan pengujian, lalu mengembalikan perubahan beserta hasil uji.

| Sebelum mulai | Yang perlu dicatat |
| --- | --- |
| Kerjakan langsung di IDE | Waktu sampai hasil siap diperiksa, langkah manual, dan kuota jika tersedia |
| Ulangi lewat Bridge dari commit awal yang sama | Gunakan spesifikasi dan kriteria lulus yang sama |
| Periksa asal hasil | Simpan ID tugas, perubahan file, pelaksana, dan bukti pengujian |
| Tetapkan batas percobaan | Sepakati batas waktu dan biaya sebelum mulai. Hentikan jika terlampaui |
| Putuskan apakah perlu dilanjutkan | Tunjukkan manfaat yang terukur sebelum menambah fitur |

Jika manusia harus memindahkan prompt atau AI lain mengambil alih implementasi, catat intervensi itu. Hasilnya mungkin tetap berguna bagi pelanggan, tetapi pengujian delegasi otomatis belum lulus.

## Jejak teknis

- [README sebelum penutupan](https://github.com/mametfloyd/integra-agent-bridge/blob/aca6413036045a6b726310071a1338ee3e71853f/README.md) memuat riwayat awal dan pengujian komponen.
- [Panduan rilis internal v1.0.0](docs/releases/antigravity-review-v1.0.0/GUIDE.md) menjelaskan batas pekerjaan dan proses pemeriksaan.
- [Pull request #38](https://github.com/mametfloyd/integra-agent-bridge/pull/38) mencatat rilis internal terakhir.

Catatan ini disusun dengan bantuan ChatGPT berdasarkan keputusan pemilik proyek dan hasil percobaan. Kami mempertahankan riwayatnya agar programmer lain dapat menilai sendiri kapan proyek ini seharusnya berhenti.

**Pertanyaan yang akhirnya menghentikan proyek ini sederhana. Jika Bridge dilepas, apakah pekerjaan pengguna menjadi lebih sulit?** Untuk dua kasus yang kami uji, kami tidak punya bukti bahwa jawabannya ya.
