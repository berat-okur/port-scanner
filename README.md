# 🔍 port-scanner

A simple **TCP connect port scanner** written from scratch in C for Linux.
I built it step by step to learn how TCP connections, sockets and port scanning work under the hood, the same idea `nmap -sT` uses.

![C](https://img.shields.io/badge/C-00599C?style=flat-square&logo=c&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![Status](https://img.shields.io/badge/version-v1-00b894?style=flat-square)

> ⚠️ **Only scan systems you own or have explicit permission to test.** Scanning other networks without permission may be illegal.

## ⚙️ How it works

For every port in the range the scanner creates a socket and tries to open a TCP connection with `connect()`.
The result depends on how the target answers:

| Target response | `connect()` result | Output |
|---|---|---|
| Connection completes (`SYN/ACK`) | returns `0` | **ACIK** (open) |
| Target refuses (`RST`) | `errno == ECONNREFUSED` | **KAPALI** (closed) |
| No answer before the timeout | any other `errno` | **FILTRELI** (filtered, probably a firewall) |

**Timeout:** By default Linux waits about 2 minutes on a port that never answers.
The scanner sets a 0.5 second limit with `setsockopt(SO_SNDTIMEO)` before calling `connect()`,
so a filtered port costs half a second instead of two minutes.

## 🚀 Build & run

```bash
git clone https://github.com/berat-okur/port-scanner.git
cd port-scanner
make
./portscanner <IP> <BASLANGIC_PORT> <BITIS_PORT>
```

### Example

Open a test port in one terminal:

```bash
nc -lvnp 4444
```

Scan it from another terminal:

```
$ ./portscanner 127.0.0.1 4443 4445
Port 4443 KAPALI
Port 4444 ACIK
Port 4445 KAPALI
```

A host that never answers shows filtered ports:

```
$ time ./portscanner 10.255.255.1 80 85
Port 80 FILTRELI
...
Port 85 FILTRELI
0,00s user 0,00s system 0% cpu 3,093 total
```

## 🗺️ Roadmap

- [x] **v1**: TCP connect scan, open / closed / filtered detection with `errno`, 0.5 s timeout
- [x] Input validation (invalid IP addresses and port ranges)
- [ ] Service names for open ports (`22` ssh, `80` http, ...)
- [ ] Multithreading with `pthread` for much faster scans
- [ ] Banner grabbing to detect service versions

## 📚 What I learned

- What an open port really is: a port with a service listening on it
- The difference between closed (`RST`, instant answer) and filtered (no answer at all) ports
- Socket programming in C: `socket()`, `struct sockaddr_in`, `htons()`, `inet_pton()`, `connect()`
- Reading why a system call failed with `errno`
- Setting socket options with `setsockopt()`, and why it must come after `socket()` and before `connect()`
- Command-line arguments with `argc` / `argv` and `atoi()`
