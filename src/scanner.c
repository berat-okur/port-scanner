/*
 * port-scanner v1 - Basit TCP connect port tarayici (C, Linux)
 *
 * Calisma mantigi:
 *   Her port icin bir TCP baglantisi kurmayi deneriz (3-way handshake).
 *   - Baglanti kurulursa (SYN -> SYN/ACK -> ACK)   => port ACIK
 *   - Karsi taraf RST donerse (ECONNREFUSED)        => port KAPALI
 *   - Belirli surede hic cevap gelmezse (timeout)   => port FILTRELI (muhtemelen firewall)
 *
 * Kullanim: ./portscanner <hedef> [port-araligi] [timeout-ms]
 *   ornek:  ./portscanner 127.0.0.1 1-1024 300
 *
 * UYARI: Sadece kendi sistemlerini veya tarama izni aldigin sistemleri tara.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define VARSAYILAN_TIMEOUT_MS 500

typedef enum { PORT_ACIK, PORT_KAPALI, PORT_FILTRELI } port_durumu;

/* Hedefi (IP veya alan adi) IPv4 adresine cevirir. Basariliysa 0 doner. */
static int hedefi_coz(const char *hedef, struct in_addr *adres)
{
    if (inet_pton(AF_INET, hedef, adres) == 1)
        return 0; /* zaten gecerli bir IP adresi */

    struct addrinfo ipucu = {0}, *sonuc = NULL;
    ipucu.ai_family = AF_INET;
    ipucu.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(hedef, NULL, &ipucu, &sonuc) != 0 || sonuc == NULL)
        return -1;

    *adres = ((struct sockaddr_in *)sonuc->ai_addr)->sin_addr;
    freeaddrinfo(sonuc);
    return 0;
}

/*
 * Tek bir portu tarar.
 * Soketi "non-blocking" moda aliyoruz: boylece connect() hemen doner ve
 * poll() ile en fazla timeout_ms kadar bekleyebiliriz. Normal (blocking)
 * connect() cevap vermeyen bir portta dakikalarca takilabilir.
 */
static port_durumu portu_tara(struct in_addr adres, int port, int timeout_ms)
{
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);

    struct sockaddr_in hedef = {0};
    hedef.sin_family = AF_INET;
    hedef.sin_port = htons((unsigned short)port); /* port numarasi ag bayt sirasina cevrilir */
    hedef.sin_addr = adres;

    port_durumu durum;
    int sonuc = connect(sock, (struct sockaddr *)&hedef, sizeof(hedef));

    if (sonuc == 0) {
        durum = PORT_ACIK; /* localhost'ta baglanti aninda kurulabilir */
    } else if (errno == EINPROGRESS) {
        /* Baglanti suruyor: soket yazilabilir olana kadar bekle */
        struct pollfd pfd = { .fd = sock, .events = POLLOUT };
        int hazir = poll(&pfd, 1, timeout_ms);

        if (hazir == 0) {
            durum = PORT_FILTRELI; /* sure doldu, cevap yok */
        } else {
            /* Baglantinin gercek sonucunu soketin hata durumundan oku */
            int hata = 0;
            socklen_t uzunluk = sizeof(hata);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &hata, &uzunluk);
            if (hata == 0)
                durum = PORT_ACIK;
            else if (hata == ECONNREFUSED)
                durum = PORT_KAPALI;
            else
                durum = PORT_FILTRELI;
        }
    } else if (errno == ECONNREFUSED) {
        durum = PORT_KAPALI;
    } else {
        durum = PORT_FILTRELI;
    }

    close(sock);
    return durum;
}

/* "1-1024" veya "80" bicimindeki port araligini ayristirir. */
static int araligi_ayristir(const char *metin, int *bas, int *son)
{
    char *tire = strchr(metin, '-');
    if (tire) {
        *bas = atoi(metin);
        *son = atoi(tire + 1);
    } else {
        *bas = *son = atoi(metin);
    }
    return (*bas >= 1 && *son <= 65535 && *bas <= *son) ? 0 : -1;
}

/* Bilinen portlar icin servis adini /etc/services dosyasindan bulur. */
static const char *servis_adi(int port)
{
    struct servent *s = getservbyport(htons((unsigned short)port), "tcp");
    return s ? s->s_name : "bilinmiyor";
}

static double simdi_sn(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

static void kullanim(const char *program)
{
    fprintf(stderr,
            "Kullanim: %s <hedef> [port-araligi] [timeout-ms]\n"
            "  ornek: %s 127.0.0.1 1-1024 300\n",
            program, program);
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        kullanim(argv[0]);
        return EXIT_FAILURE;
    }

    const char *hedef = argv[1];
    int bas = 1, son = 1024;
    int timeout_ms = VARSAYILAN_TIMEOUT_MS;

    if (argc >= 3 && araligi_ayristir(argv[2], &bas, &son) != 0) {
        fprintf(stderr, "Hata: gecersiz port araligi '%s' (1-65535 olmali)\n", argv[2]);
        return EXIT_FAILURE;
    }
    if (argc >= 4) {
        timeout_ms = atoi(argv[3]);
        if (timeout_ms <= 0) {
            fprintf(stderr, "Hata: timeout pozitif bir sayi olmali\n");
            return EXIT_FAILURE;
        }
    }

    struct in_addr adres;
    if (hedefi_coz(hedef, &adres) != 0) {
        fprintf(stderr, "Hata: '%s' cozumlenemedi\n", hedef);
        return EXIT_FAILURE;
    }

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &adres, ip, sizeof(ip));
    printf("Hedef: %s (%s) | Portlar: %d-%d | Timeout: %d ms\n\n", hedef, ip, bas, son, timeout_ms);
    printf("%-10s %-10s %s\n", "PORT", "DURUM", "SERVIS");

    int acik = 0, filtreli = 0;
    double baslangic = simdi_sn();

    for (int port = bas; port <= son; port++) {
        port_durumu d = portu_tara(adres, port, timeout_ms);
        if (d == PORT_ACIK) {
            char port_metni[16];
            snprintf(port_metni, sizeof(port_metni), "%d/tcp", port);
            printf("%-10s %-10s %s\n", port_metni, "acik", servis_adi(port));
            acik++;
        } else if (d == PORT_FILTRELI) {
            filtreli++;
        }
    }

    int toplam = son - bas + 1;
    printf("\nTarama bitti: %d port, %d acik, %d kapali, %d filtreli (%.2f sn)\n",
           toplam, acik, toplam - acik - filtreli, filtreli, simdi_sn() - baslangic);
    return EXIT_SUCCESS;
}
