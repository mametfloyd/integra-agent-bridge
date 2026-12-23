# Panduan Operator RC26: Pengumpulan Otomatis Terawasi

## Persiapan
Gunakan Node 24 pada checkout bridge yang telah ditinjau. Siapkan worktree terpisah yang bersih pada commit dasar template RC25, lalu verifikasi `HEAD` dan snapshot yang disetujui secara manual. Gunakan direktori state privat (`ROOT`) yang sudah ada di luar kedua repositori. Pastikan operator tetap memegang kendali atas kedua direktori dan hentikan editor lain yang berjalan bersamaan. Tidak ada peluncuran model, penemuan worktree, operasi Git, atau eksekusi kode hasil generasi yang dilakukan secara otomatis.

## Memulai Pengumpulan (`start`)
Jalankan satu kolektor per tugas dengan perintah berikut:

```text
node ci/Integra-RC26-Auto.cjs start ROOT PROJECT ABSOLUTE_WORKTREE TEMPLATE_JSON
```

Salin prompt yang dicetak satu kali ke Antigravity Desktop di worktree tersebut dan biarkan kolektor tetap terbuka. Berkas kontrol akhir berupa objek JSON kosong (`{}`) yang dinamai sesuai digest paket. Berkas ini hanya menandakan proses selesai—jangan pernah menyetujui perubahan hanya berdasarkan sinyal ini.

## Melanjutkan Setelah Interupsi (`resume`)
Jika proses terputus, gunakan jalur tepercaya yang sama beserta `REQUEST_ID` yang dicetak sebelumnya. Jangan mengirim ulang prompt.

```text
node ci/Integra-RC26-Auto.cjs resume ROOT PROJECT ABSOLUTE_WORKTREE REQUEST_ID
node ci/Integra-RC25-Handoff.cjs cancel ROOT PROJECT REQUEST_ID
```

Batas waktu awal 15 menit tetap berlaku. Jika penulisan berkas penanda belum selesai, lengkapi berkas penanda tersebut lalu jalankan `resume`. Untuk lock yatim atau penulisan inbox yang parsial, lakukan rekonsiliasi manual sesuai prosedur RC25.

## Peninjauan Wajib dan Kode Keluar
- Tinjau isi `drafts/REQUEST_ID` secara wajib sebelum menerapkan perubahan apa pun.
- Pastikan berkas penanda tidak dimasukkan ke dalam Git.
- Kode keluar: `0` berarti `AUDIT_REQUIRED`, `2` berarti status terminal lain, dan `1` berarti terblokir (`blocked`).
