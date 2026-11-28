# 🔍 port-scanner

A simple **TCP connect port scanner** written from scratch in C for Linux.
I built it to learn how TCP connections, sockets and port scanning work under the hood, the same idea `nmap -sT` uses.

![C](https://img.shields.io/badge/C11-00599C?style=flat-square&logo=c&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![Status](https://img.shields.io/badge/version-v1-00b894?style=flat-square)

> ⚠️ **Only scan systems you own or have explicit permission to test.** Scanning other networks without permission may be illegal.

## ⚙️ How it works

For every port in the range the scanner tries to open a TCP connection (the 3-way handshake):

| Target response | Meaning | Result |
|---|---|---|
| `SYN/ACK` (connection completes) | A service is listening | **open** |
| `RST` (`ECONNREFUSED`) | Nothing is listening | **closed** |
| No reply before the timeout | Packets are probably dropped by a firewall | **filtered** |

The socket is switched to **non-blocking mode** and `poll()` waits at most `timeout-ms` for an answer.
A normal blocking `connect()` could hang for minutes on a filtered port.
Service names for open ports come from `/etc/services` through `getservbyport()`.

## 🚀 Build & run

```bash
git clone https://github.com/berat-okur/port-scanner.git
cd port-scanner
make
./portscanner <target> [port-range] [timeout-ms]
```

| Argument | Default | Example |
|---|---|---|
| `target` | required | `127.0.0.1`, `localhost`, `scanme.nmap.org` |
| `port-range` | `1-1024` | `22`, `1-65535` |
| `timeout-ms` | `500` | `300` |

### Example

```
$ ./portscanner 127.0.0.1 1-1024
Hedef: 127.0.0.1 (127.0.0.1) | Portlar: 1-1024 | Timeout: 500 ms

PORT       DURUM      SERVIS
22/tcp     acik       ssh
80/tcp     acik       http

Tarama bitti: 1024 port, 2 acik, 1022 kapali, 0 filtreli (0.03 sn)
```

> `scanme.nmap.org` is a host the Nmap project explicitly allows people to scan for testing.

## 🗺️ Roadmap

- [x] **v1**: TCP connect scan, timeout with non-blocking sockets, service names, open / closed / filtered results
- [ ] **v2**: Multithreading with `pthread` for much faster scans
- [ ] **v3**: Banner grabbing (read the first response of a service to detect its version)
- [ ] **v4**: Output to a file (text / JSON)

## 📚 What I learned

- How the TCP 3-way handshake works and how open, closed and filtered ports differ
- Socket programming in C: `socket()`, `connect()`, `getaddrinfo()`, `htons()`
- Non-blocking I/O with `fcntl()` and `poll()`, and reading the result with `getsockopt(SO_ERROR)`
