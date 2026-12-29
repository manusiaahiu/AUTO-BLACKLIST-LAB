# Auto Blacklist Lab

Lab sharing knowledge SOC terdiri dari dua aplikasi independen. Artefact menyimpan dan menerbitkan threat feed. Firewall Simulator menyimpan konfigurasi firewall di browser dan menarik file TXT melalui HTTP dari server Artefact.

## Jalankan keduanya offline

1. Ekstrak ZIP ke satu folder. Node.js 21 atau lebih baru perlu sudah terpasang sebelum mulai.
2. Di Windows, klik dua kali **Start-Lab.cmd**. Di Linux atau macOS, jalankan `node start-lab.mjs`.
3. Buka **External Connectors** di Firewall Simulator, lalu klik **Hubungkan 3 feed lokal**. Ketiga connector langsung melakukan pull ke server Artefact.
4. Masukkan IOC di halaman Artefact dan klik **Simpan indikator**. Di Firewall Simulator, klik **Refresh now** dan buka **View Entries** untuk membuktikan IOC yang baru masuk.
5. Tekan **Ctrl+C** di jendela launcher untuk menghentikan kedua server.

Launcher memakai dua server lokal dan tidak mengunduh paket apa pun. URL browser dan URI connector semuanya menggunakan `127.0.0.1`.

| Aplikasi | URL lokal | Perintah manual dari folder aplikasi |
| --- | --- | --- |
| Artefact | http://127.0.0.1:8787 | `node artefact.mjs` |
| Firewall Simulator | http://127.0.0.1:8788/firewall#connectors | `node firewall.mjs` |

Untuk demo pull, buka Artefact melalui alamat server di atas agar data yang disimpan langsung masuk ke endpoint TXT. Membuka file HTML langsung dari File Explorer menggunakan penyimpanan browser tersendiri untuk ekspor manual.

Kedua proses bisa berjalan pada host berbeda. Jika Artefact berjalan pada host lain, set `LAB_ARTEFACT_ORIGIN` pada proses Firewall Simulator ke origin Artefact, misalnya `http://192.0.2.20:8787`. Jika URL yang dilihat peserta berbeda dengan URL internal tersebut, set juga `LAB_ARTEFACT_LINK` pada proses Firewall Simulator. Untuk mengubah tautan dari Artefact ke simulator, set `LAB_FIREWALL_LINK` pada proses Artefact.

Jika ingin mempertahankan feed dari instalasi lokal sebelumnya, salin folder `.lab-data` lama ke dalam folder `artefact` sebelum menjalankan server. Untuk konfigurasi simulator yang sudah dibuat di browser, edit URI connector lama agar mengarah ke alamat Artefact.

## Demo tiga latihan

Di **Artefact**, masukkan data uji dan klik **Simpan indikator**. Klik **Salin URL** pada kartu feed yang sesuai. Di **Firewall Simulator → External Connectors**, klik **Create New**, pilih tipe, dan tempel URI dari Artefact. Gunakan **View Entries** untuk melihat isi snapshot yang sudah ditarik.

| Skenario | Masukkan ke Artefact | Konfigurasi di Firewall Simulator | Hasil uji |
| --- | --- | --- | --- |
| IP | `198.51.100.77` | Connector IP Address. Pilih feed sebagai Destination pada policy LAN → WAN dengan aksi DENY. Klik Naik sampai berada di atas Users to Internet. | DENY di Forward Traffic |
| Domain | `phishing.example.test` | Connector Domain Name. Pilih feed sebagai Remote Category pada DNS Filter dan action Block. Kaitkan profil ke Users to Internet. | BLOCK di Security Events, kategori DNS Filter |
| Hash | `b10a8db164e0754105b7a99be72e3fe5` | Connector Malware Hash. Aktifkan Use external malware block list pada AntiVirus, pilih feed dan action Block. Kaitkan profil ke Users to Internet. | BLOCK di Security Events, kategori AntiVirus |

Dari menu **Traffic Logs**, jalankan traffic contoh sebelum konfigurasi dan ulangi setelah konfigurasi. Untuk mendemokan perubahan, hapus IOC dari Artefact, uji lagi sebelum refresh, pilih **Refresh now**, lalu jalankan traffic yang sama. Untuk unduhan HTTPS di simulator, pilih **Deep Inspection** untuk menyediakan isi file pada tahap inspeksi. Simulator memakai traffic sintetis dan contoh hash buatan.

## Tarik feed dengan perangkat FortiGate lab

Jalankan aplikasi Artefact pada host yang dapat dijangkau FortiGate. Simulasi di browser dapat tetap berjalan di aplikasi Firewall Simulator yang terpisah.

### PowerShell
```powershell
cd artefact
$env:LAB_HOST = "0.0.0.0"
node artefact.mjs
```

### Bash
```bash
cd artefact
LAB_HOST=0.0.0.0 node artefact.mjs
```

Di **Security Fabric > External Connectors**, buat satu connector per feed dan gunakan alamat nyata host Artefact. Contoh jika host Artefact menggunakan alamat lab `192.0.2.20`.

| Tipe | URI |
| --- | --- |
| IP Address | `http://192.0.2.20:8787/ip.txt` |
| Domain Name | `http://192.0.2.20:8787/domain.txt` |
| Malware Hash | `http://192.0.2.20:8787/hash.txt` |

Artefact juga menerima alias `/domain/txt`. Saat dibuka lewat alamat host jaringan, tombol **Salin URL** memakai alamat tersebut. Atur `LAB_PUBLIC_ORIGIN` jika perlu menampilkan origin lain. Untuk HTTPS langsung, atur `LAB_TLS_CERT` dan `LAB_TLS_KEY` ke file PEM sebelum memulai Artefact. Gunakan hostname dan rantai sertifikat yang dipercaya FortiGate. Instalasi lokal menggunakan feed bersama tanpa autentikasi untuk jaringan lab yang terkendali.

## Referensi

- [Configuring a threat feed](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/379433/configuring-a-threat-feed)
- [IP address threat feed](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/891236/ip-address-threat-feed)
- [Domain name external feed](https://docs.fortinet.com/document/fortigate/7.6.1/administration-guide/195303/domain-name-external-feed)
- [Malware hash external feed](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/913906/malware-hash-external-feed)
