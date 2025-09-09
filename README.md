# TCP-IP-Vulnerabilities

**Deskripsi singkat**
Repo ini berisi ringkasan materi minggu lalu tentang kerentanan protokol TCP/IP, penjelasan teori penting, langkah-langkah praktikum (simulasi TCP SYN Flood), serta panduan analisis forensik trafik menggunakan Wireshark/tshark.

---

## Daftar Isi

1. [Latar Belakang & Tujuan](#latar-belakang--tujuan)
2. [Teori Inti (diperluas)](#teori-inti-diperluas)

   * IPv4 vs IPv6 (header & implikasi keamanan)
   * TCP — three-way handshake & state machine
   * SYN Flood — mekanisme serangan secara detail
   * IP spoofing (blind / non-blind)
   * UDP: karakteristik dan risiko
3. [Setup Lab (reproducible)](#setup-lab-reproducible)
4. [Langkah Simulasi (perintah)](#langkah-simulasi-perintah)
5. [Capture & Analisis Trafik (Wireshark / tshark)](#capture--analisis-trafik-wireshark--tshark)
6. [Deteksi & Indikator Kompromi (IoC)](#deteksi--indikator-kompromi-ioc)
7. [Mitigasi & Hardening (praktis)](#mitigasi--hardening-praktis)
8. [Etika & Keamanan Praktikum](#etika--keamanan-praktikum)
9. [Struktur Repo yang Direkomendasikan](#struktur-repo-yang-direkomendasikan)
10. [Referensi & Bacaan Lanjutan](#referensi--bacaan-lanjutan)

---

# Latar Belakang & Tujuan

**Mengapa ini penting?**
TCP/IP adalah fondasi komunikasi jaringan; kerentanannya berdampak ke seluruh layanan aplikasi di atasnya. tujuan ringkasan ini adalah agar mahasiswa dapat:

* Memahami struktur dan titik lemah protokol IP/TCP/UDP.
* Menjalankan dan menganalisis serangan SYN Flood dalam lab tertutup.
* Mengidentifikasi gejala serangan dan menerapkan mitigasi dasar pada host/jaringan.

---

# Teori Inti 

## 1. IPv4 vs IPv6 — header & implikasi keamanan (ringkasan)

**IPv4 header (inti):** Version, IHL, Type of Service (DSCP+ECN), Total Length, Identification, Flags, Fragment Offset, TTL, Protocol, Header Checksum, Source IP, Destination IP, Options.

* **Implikasi keamanan:** IP tidak memverifikasi kebenaran alamat sumber → memungkinkan *IP spoofing*. Field opsi/fragmentasi dapat disalahgunakan untuk evade detection (fragmentation attacks).

**IPv6 header (inti):** Version, Traffic Class, Flow Label, Payload Length, Next Header, Hop Limit, Source IPv6, Destination IPv6.

* IPv6 menyederhanakan header (beberapa field IPv4 dihilangkan / dipindah ke extension headers). Meskipun lebih modern, ancaman seperti spoofing, MiTM, dan amplification tetap relevan jika deployment tidak benar.

## 2. TCP Three-Way Handshake & state machine

Handshake:

```
Client -> Server : [SYN, seq=x]
Server -> Client : [SYN, ACK, seq=y, ack=x+1]
Client -> Server : [ACK, ack=y+1]
-- koneksi ESTABLISHED --
```

**State penting:** LISTEN → SYN-RECEIVED → ESTABLISHED.
SYN Flood mengeksploitasi state `SYN-RECEIVED` di server (half-open connections) sehingga tabel koneksi/ backlog penuh.

## 3. SYN Flood — mekanisme serangan (detail)

* Penyerang mengirim banyak paket TCP dengan flag `SYN` dan seringkali memakai sumber IP palsu (*spoofed*).
* Server membalas dengan `SYN-ACK` dan menunggu `ACK` final; jika `ACK` tidak datang, entri koneksi menumpuk sampai backlog penuh.
* Efek: server tidak lagi bisa menerima koneksi sah → **Denial of Service (DoS)**.

Faktor yang memperparah:

* IP spoofing → sulit dilacak sumber asli.
* Backlog default kernel kecil → mudah dieksploitasi.
* Penggunaan `--flood`/raw sockets pada tools memungkinkan pengiriman sangat cepat.

## 4. IP spoofing: blind vs non-blind

* **Non-blind spoofing:** penyerang dapat melihat lalu-lintas antara korban dan target → dapat menyesuaikan payload/sequence karena mendapatkan balasan.
* **Blind spoofing:** penyerang tidak melihat balasan; biasanya digunakan di DoS (cukup kirim SYN dengan source palsu).

## 5. UDP — karakteristik & risiko

* Connectionless, tanpa retransmission/sequence; overhead kecil → cocok untuk DNS, VoIP.
* **Risiko:** UDP flood, amplification (mis. DNS amplification) dan optional checksum membuat manipulasi lebih mudah bila proteksi minim.

---

# Setup Lab (reproducible)

**Komponen:**

* 2 VM atau mesin terisolasi dalam jaringan internal:

  * `Attacker` — Kali Linux (atau distro lain dengan hping3/nping).
  * `Victim` — Linux (mis: Ubuntu) atau Windows.
* Network: gunakan host-only atau internal virtual switch (JANGAN gunakan jaringan publik/internet).
* Tools: `hping3`, `nmap` (nping), `wireshark`, `tshark`.

**Contoh jaringan sederhana:**

```
Attacker (10.0.2.10) <--> Switch/VLAN internal <--> Victim (10.0.2.20)
```

**Persiapan (Debian/Ubuntu):**

```bash
sudo apt update
sudo apt install -y hping3 nmap wireshark tshark
```

---

# Langkah Simulasi (perintah)

> **Peringatan:** Jalankan hanya di lab tertutup, tidak pada jaringan produksi atau internet.

**hping3 (SYN flood, spoof source):**

```bash
sudo hping3 -c 15000 -d 120 -S -w 64 -p 80 --flood --rand-source 10.0.2.20
```

Keterangan singkat flag:

* `-c 15000` jumlah paket (opsional jika `--flood`).
* `-d 120` payload size.
* `-S` set SYN flag.
* `-w 64` TCP window size.
* `-p 80` target port.
* `--flood` kirim secepat mungkin.
* `--rand-source` spoof source IP acak.

**nping (alternatif, controlled rate):**

```bash
sudo nping --tcp -p 80 --flags SYN --data-length 120 --count 15000 --rate 100000 --interface eth0 10.0.2.20
```

---

# Capture & Analisis Trafik (Wireshark / tshark)

## Wireshark — filter & visualisasi

* Filter untuk melihat `SYN` tanpa `ACK`:

  ```
  tcp.flags.syn == 1 and tcp.flags.ack == 0
  ```
* Filter SYN-ACK:

  ```
  tcp.flags.syn == 1 and tcp.flags.ack == 1
  ```
* Filter semua RST:

  ```
  tcp.flags.reset == 1
  ```
* Gunakan **Statistics → I/O Graph** untuk melihat spike trafik.
* Gunakan **Statistics → Protocol Hierarchy** untuk melihat proporsi paket TCP/UDP/ICMP.

## tshark / command line (contoh penghitungan)

* Hitung jumlah SYN tanpa ACK:

```bash
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src | wc -l
```

* Tampilkan top 10 source IP untuk SYN:

```bash
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src | sort | uniq -c | sort -nr | head -n 10
```

**Analisis yang diharapkan dalam kasus SYN Flood:**

* Rasio SYN : SYN-ACK tinggi (banyak SYN, sedikit ACK balik).
* Banyak sumber IP (jika spoofed) atau beberapa IP mengirim jumlah besar (jika botnet).
* Spike sudden pada I/O graph bersamaan saat serangan.

---

# Deteksi & Indikator Kompromi (IoC)

* Lonjakan *half-open* connections pada server (netstat / ss menunjukkan banyak `SYN_RECV`).
* Rasio koneksi yang tidak pernah mencapai ESTABLISHED.
* Banyak SYN dari IP-address yang tidak pernah menerima balasan pada jaringan lokal (indikator spoofing).
* Di IDS/IPS: signature berbasis rasio SYN/ACK, rate limit threshold.

Contoh cek cepat di server Linux:

```bash
ss -s
# atau
netstat -nat | grep SYN_RECV | wc -l
```

---

# Mitigasi & Hardening (praktis)

**1. Kernel / TCP tuning (Linux)**
Aktifkan SYN cookies:

```bash
sudo sysctl -w net.ipv4.tcp_syncookies=1
# persist: tambahkan ke /etc/sysctl.conf
```

Atur backlog & retries:

```bash
sudo sysctl -w net.ipv4.tcp_max_syn_backlog=2048
sudo sysctl -w net.ipv4.tcp_synack_retries=2
```

**2. Firewall / Rate limiting (iptables example)**
Batasi rate SYN:

```bash
sudo iptables -N SYN_FLOOD_PROTECT
sudo iptables -A INPUT -p tcp --syn -j SYN_FLOOD_PROTECT
sudo iptables -A SYN_FLOOD_PROTECT -m limit --limit 25/s --limit-burst 100 -j RETURN
sudo iptables -A SYN_FLOOD_PROTECT -j DROP
```

(Aturan modern: gunakan `nftables` untuk production.)

**3. Infrastruktur & jaringan**

* Gunakan reverse proxies / load balancers yang support SYN cookies / TCP offload.
* Rate limit pada edge (ISP / upstream) dan gunakan scrubbing services untuk DDoS besar.
* Stateless filters di jaringan untuk men-drop paket dengan signature suspicious.

**4. IDS / Monitoring**

* Deploy IDS (Suricata, Snort) dengan signature SYN flood detection.
* Monitoring real-time dan threshold alert untuk anomali rasio SYN/ESTABLISHED.

---

# Etika & Keamanan Praktikum

* JANGAN melakukan testing di jaringan publik.
* Dapatkan izin tertulis dari pemilik jaringan sebelum melakukan serangan terkontrol.
* Simulasi hanya di lingkungan terisolasi (VM internal / lab).
* Catat waktu, alat, dan parameter eksperimen untuk reproduksi & audit.

---

# Struktur Repo yang Direkomendasikan

```
tcp-ip-vulnerabilities/
├─ README.md                # (file ini)
├─ LAB/                     # instruksi lab step-by-step
│  ├─ lab-setup.md
│  ├─ run-hping3.sh
│  └─ run-nping.sh
├─ PCAPS/                   # (opsional) contoh .pcap (anonymized)
├─ NOTES/                   # ringkasan teori & slide
│  ├─ ipv4-ipv6.md
│  ├─ syn-flood-explained.md
│  └─ mitigation.md
├─ CONTRIBUTING.md
├─ SECURITY.md
└─ LICENSE
```
---

---
# Referensi & Bacaan Lanjutan

* Hafara Firdausi — *02 TCP/IP Vulnerabilities* (slide kuliah).
* Firewall.cx — Performing a TCP SYN Flood Attack & Detecting it with Wireshark.
* Dokumentasi `hping3`, `nping`, `wireshark`, `tshark`.
* Sumber mitigasi: dokumentasi kernel Linux (sysctl tcp\_syncookies, tcp\_max\_syn\_backlog), panduan iptables/nftables.

