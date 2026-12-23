# Antigravity Review v1.0.0

Rilis internal Windows untuk satu operator. Paket ini mempertahankan kode RC32 yang sudah diuji. Pengguna RC32 tidak perlu memasang ulang. Nama skrip RC32 dan versi komponen lama tetap sama. Simpan ZIP sebagai arsip pembaruan dari RC30. Instalasi baru tetap memerlukan profil tunnel, proxy 0.5.3, Node 24, dan CLI agy 1.6.3 yang sudah terhubung ke akun operator.

## Memulai pekerjaan

Biarkan Antigravity dan tunnel aktif. Tidak perlu membuka project di Desktop, memilih worktree, atau menyalin prompt. Sampaikan nama repository, tujuan, dan batas pekerjaan di ChatGPT.

> Esme, siapkan project baru bernama contoh-web di akun mametfloyd. Buat repository privat dengan README awal, daftarkan ke Bridge, lalu buat draf halaman beranda dan CSS. Jangan terbitkan.

Pembuatan repository menggunakan akses GitHub tersendiri. Pastikan repository dan commit awal tersedia sebelum registrasi. Operator memverifikasi nama, ID numerik GitHub, commit dasar, dan berkas sumber yang boleh dikirim. Registrasi tidak memberi akses ke hosting. Gunakan hanya konten yang boleh diproses oleh CLI. Jangan sertakan kredensial atau data pribadi pelanggan.

## Alur dan batas

- Project baru menggunakan nama repository huruf kecil dalam akun mametfloyd. Gunakan ID GitHub yang terverifikasi.
- Satu tugas dapat memuat 1–10 sumber dan 1–10 keluaran teks. Batas 12.000 karakter per berkas, 48.000 byte JSON masukan dan 40.000 byte JSON keluaran. Sertakan isi awal setiap berkas yang akan diubah.
- Enam reservasi per hari UTC dipakai bersama semua project. Pergantian hari terjadi pukul 07.00 WIB. Percobaan gagal dapat memakai satu reservasi.
- Hasil berstatus AUDIT_REQUIRED memerlukan pemeriksaan perubahan dan pengujian. Pekerja lokal tidak menjalankan kode hasil model, menggabungkan perubahan, atau menerbitkan situs.
- Setelah koneksi terputus, ambil hasil dengan identitas repository dan ID tugas lama. Jika muncul RECONCILE_REQUIRED, periksa status sebelum membuat tugas lain. Jangan hapus catatan reservasi.
- Jika tunnel tidak berjalan setelah login, gunakan 3-Jalankan-Tunnel.cmd sekali setelah memastikan tunnel lama sudah berhenti. Refresh Antigravity Review jika alat belum terdeteksi. Jangan membagikan profil atau log mentah.
- Jika perlu kembali ke RC30, tunggu tugas aktif selesai, jalankan 2-Kembali-RC30.cmd, sambungkan kembali tunnel dan refresh konektor. Jangan menghapus direktori state.
