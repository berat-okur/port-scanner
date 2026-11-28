# 🔍 port-scanner

**[English](#-english) · [Türkçe](#-türkçe)**

![C](https://img.shields.io/badge/C-00599C?style=flat-square&logo=c&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![pthreads](https://img.shields.io/badge/pthreads-multithreaded-555?style=flat-square)
![Status](https://img.shields.io/badge/version-v2-00b894?style=flat-square)

---

## 🇬🇧 English

A **multithreaded TCP connect port scanner** written from scratch in C for Linux.
I built it step by step to learn how TCP connections, sockets, threads and port scanning work under the hood, the same idea `nmap -sT` uses.

> ⚠️ **Only scan systems you own or have explicit permission to test.** Scanning other networks without permission may be illegal.

### ✨ Features

- **Open / closed / filtered** detection for every port
- **0.5 s connect timeout**, so filtered ports never hang the scan
- **Multithreading** with `pthread`: up to 500 ports are scanned at the same time
- **Service names** for open ports from `/etc/services` (`22` ssh, `80` http, ...)
- **Banner grabbing**: reads the first message a service sends, which often reveals its type and version
- Input validation for the IP address, port range and thread count
- Results printed in port order, with a summary and the total scan time

### ⚙️ How it works

**1. Port state.** For each port the scanner creates a socket and calls `connect()`. The result depends on how the target answers:

| Target response | `connect()` result | State |
|---|---|---|
| Connection completes (`SYN/ACK`) | returns `0` | **open** |
| Target refuses (`RST`) | `errno == ECONNREFUSED` | **closed** |
| No answer before the timeout | any other `errno` | **filtered** (probably a firewall) |

**2. Timeout.** By default Linux waits about 2 minutes on a port that never answers. `setsockopt(SO_SNDTIMEO)` sets a 0.5 s limit before `connect()` is called.

**3. Multithreading.** Scanning is mostly waiting for answers, so the CPU is almost idle. Each thread takes every N-th port (thread 0: ports 1, 101, 201...; thread 1: ports 2, 102, 202...), so many ports are waited on at the same time. Every thread writes only to its own ports' slots in a shared results array, so no lock (mutex) is needed.

**4. Banner grabbing.** On an open port the scanner waits up to 1 s with `recv()` for the service's first message, for example `SSH-2.0-OpenSSH_9.6`.

**5. Output.** `getservbyport()` is not thread-safe, so service names are looked up in the main thread after all threads have finished. This also lets the results be printed in port order.

### 🚀 Build & run

```bash
git clone https://github.com/berat-okur/port-scanner.git
cd port-scanner
make
./portscanner <IP> <START_PORT> <END_PORT> [THREADS]
```

`THREADS` is optional: default 100, maximum 500.

```
$ ./portscanner 127.0.0.1 1 10000
Hedef: 127.0.0.1 | Portlar: 1-10000 | Thread: 100

PORT       SERVIS         BANNER
22/tcp     ssh            SSH-2.0-OpenSSH_9.6
8080/tcp   http-alt

Tarama bitti: 10000 port, 2 acik, 9998 kapali, 0 filtreli (0.04 sn)
```

> Program output is in Turkish: **ACIK** = open, **KAPALI** = closed, **FILTRELI** = filtered.

### 🗺️ Roadmap

- [x] TCP connect scan with open / closed / filtered detection
- [x] 0.5 s timeout
- [x] Input validation (IP address, port range, thread count)
- [x] Service names for open ports
- [x] Multithreading with `pthread`
- [x] Banner grabbing
- [ ] Output to a file (text / JSON)

### 📚 What I learned

- What an open port really is: a port with a service listening on it
- The difference between closed (`RST`, instant answer) and filtered (no answer at all) ports
- Socket programming in C: `socket()`, `struct sockaddr_in`, `htons()`, `inet_pton()`, `connect()`, `recv()`
- Reading why a system call failed with `errno`
- Socket options with `setsockopt()`, and why they must be set after `socket()` and before `connect()`
- Pointers, `NULL` checks and why a NULL pointer dereference crashes a program
- Threads with `pthread_create()` / `pthread_join()`, splitting work between threads, race conditions and thread safety
- Command-line arguments with `argc` / `argv`

---

## 🇹🇷 Türkçe

Linux için C ile sıfırdan yazılmış, **çok thread'li bir TCP connect port tarayıcı**.
TCP bağlantılarının, soketlerin, thread'lerin ve port taramanın arka planda nasıl çalıştığını öğrenmek için adım adım geliştirdim. `nmap -sT` de aynı yöntemi kullanır.

> ⚠️ **Sadece kendi sistemlerini veya açıkça izin aldığın sistemleri tara.** Başka ağları izinsiz taramak suç olabilir.

### ✨ Özellikler

- Her port için **açık / kapalı / filtreli** tespiti
- **0.5 saniyelik bağlantı timeout'u**: filtreli portlar taramayı kilitlemez
- `pthread` ile **çok thread'li tarama**: aynı anda 500 porta kadar taranabilir
- Açık portlar için `/etc/services` dosyasından **servis isimleri** (`22` ssh, `80` http, ...)
- **Banner grabbing**: servisin gönderdiği ilk mesajı okur, bu mesaj çoğunlukla servisin türünü ve sürümünü gösterir
- IP adresi, port aralığı ve thread sayısı için giriş kontrolü
- Sonuçlar port sırasıyla, bir özet ve toplam tarama süresiyle birlikte yazdırılır

### ⚙️ Nasıl çalışır

**1. Port durumu.** Tarayıcı her port için bir soket oluşturur ve `connect()` çağırır. Sonuç, hedefin nasıl cevap verdiğine bağlıdır:

| Hedefin cevabı | `connect()` sonucu | Durum |
|---|---|---|
| Bağlantı kurulur (`SYN/ACK`) | `0` döner | **açık** |
| Hedef reddeder (`RST`) | `errno == ECONNREFUSED` | **kapalı** |
| Süre dolana kadar cevap gelmez | başka bir `errno` | **filtreli** (muhtemelen firewall) |

**2. Timeout.** Linux, hiç cevap vermeyen bir portta varsayılan olarak yaklaşık 2 dakika bekler. `connect()` çağrılmadan önce `setsockopt(SO_SNDTIMEO)` ile 0.5 saniyelik bir sınır konur.

**3. Multithreading.** Port taramanın büyük kısmı cevap beklemekle geçer, işlemci neredeyse boştur. Her thread her N'inci portu alır (thread 0: 1, 101, 201...; thread 1: 2, 102, 202...). Böylece birçok portun cevabı aynı anda beklenir. Her thread ortak sonuç dizisinde sadece kendi portlarının yerine yazar, bu yüzden kilide (mutex) gerek yoktur.

**4. Banner grabbing.** Tarayıcı açık bir portta, servisin ilk mesajı için `recv()` ile en fazla 1 saniye bekler. Örnek mesaj: `SSH-2.0-OpenSSH_9.6`.

**5. Çıktı.** `getservbyport()` thread-safe değildir. Bu yüzden servis isimleri, bütün thread'ler bittikten sonra ana thread'de bulunur. Bu sayede sonuçlar port sırasıyla da yazdırılabilir.

### 🚀 Derleme ve çalıştırma

```bash
git clone https://github.com/berat-okur/port-scanner.git
cd port-scanner
make
./portscanner <IP> <BASLANGIC_PORT> <BITIS_PORT> [THREAD_SAYISI]
```

`THREAD_SAYISI` isteğe bağlıdır: varsayılan 100, en fazla 500.

Kendi bilgisayarında denemek için bir terminalde `nc -lvnp 4444` ile bir port aç, başka bir terminalde `./portscanner 127.0.0.1 4440 4450` ile tara.

### 🗺️ Yol haritası

- [x] Açık / kapalı / filtreli tespitiyle TCP connect taraması
- [x] 0.5 saniyelik timeout
- [x] Giriş kontrolü (IP adresi, port aralığı, thread sayısı)
- [x] Açık portlar için servis isimleri
- [x] `pthread` ile multithreading
- [x] Banner grabbing
- [ ] Sonuçları dosyaya kaydetme (metin / JSON)

### 📚 Öğrendiklerim

- Açık portun gerçekte ne olduğu: üzerinde bir servisin dinlediği port
- Kapalı port (`RST`, anında cevap) ile filtreli port (hiç cevap yok) arasındaki fark
- C ile soket programlama: `socket()`, `struct sockaddr_in`, `htons()`, `inet_pton()`, `connect()`, `recv()`
- Bir sistem çağrısının neden başarısız olduğunu `errno` ile okumak
- `setsockopt()` ile soket ayarları ve bu ayarların neden `socket()`'ten sonra, `connect()`'ten önce yapılması gerektiği
- Pointer'lar, `NULL` kontrolü ve NULL pointer erişiminin programı neden çökerttiği
- `pthread_create()` / `pthread_join()` ile thread'ler, işi thread'ler arasında bölmek, race condition ve thread safety
- `argc` / `argv` ile komut satırı argümanları
