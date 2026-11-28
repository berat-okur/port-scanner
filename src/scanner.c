/*
 * port-scanner - Cok thread'li TCP connect port tarayici (C, Linux)
 *
 * Kullanim: ./portscanner <IP> <BASLANGIC_PORT> <BITIS_PORT> [THREAD_SAYISI]
 * Ornek:    ./portscanner 127.0.0.1 1 1024
 *           ./portscanner 127.0.0.1 1 65535 200
 *
 * Ozellikler:
 *   - Her port icin ACIK / KAPALI / FILTRELI tespiti (connect + errno)
 *   - 0.5 saniyelik baglanti timeout'u (setsockopt)
 *   - Acik portlar icin servis adi (/etc/services) ve banner (servisin ilk mesaji)
 *   - pthread ile ayni anda birden fazla portu tarama
 *
 * UYARI: Sadece kendi sistemlerini veya izin aldigin sistemleri tara.
 */

#include <errno.h>      // errno, ECONNREFUSED: connect() neden basarisiz oldu?
#include <stdio.h>      // printf
#include <stdlib.h>     // atoi, calloc, free
#include <string.h>     // strlen
#include <arpa/inet.h>  // inet_pton, htons: IP ve port cevirileri
#include <sys/socket.h> // socket, connect, setsockopt, recv
#include <sys/time.h>   // struct timeval, gettimeofday
#include <netdb.h>      // getservbyport: port numarasindan servis adi
#include <pthread.h>    // pthread_create, pthread_join
#include <unistd.h>     // close

#define VARSAYILAN_THREAD 100 // thread sayisi verilmezse kullanilacak deger
#define EN_FAZLA_THREAD   500 // cok fazla thread sistemi zorlar, ust sinir koyuyoruz
#define BANNER_BOYUTU     128 // banner icin ayrilan yer (karakter)

/* Bir portun olasi durumlari */
enum durum { KAPALI = 0, ACIK, FILTRELI };

/* Bir portun tarama sonucu */
struct sonuc
{
    enum durum durum;            // ACIK / KAPALI / FILTRELI
    char banner[BANNER_BOYUTU];  // acik portta servisin gonderdigi ilk mesaj (yoksa bos)
};

/*
 * Her thread'e gonderilen bilgiler.
 * pthread_create, thread fonksiyonuna sadece TEK bir arguman (void *) gonderebilir.
 * Birden fazla bilgi gondermek icin hepsini bir struct'a koyup onun adresini veriyoruz.
 */
struct thread_bilgisi
{
    struct in_addr ip;        // taranacak IP
    int bas, son;             // taranacak port araligi
    int thread_no;            // bu thread'in numarasi (0, 1, 2, ...)
    int thread_sayisi;        // toplam thread sayisi
    struct sonuc *sonuclar;   // sonuclarin yazilacagi ortak dizi
};

/*
 * Banner'daki yazdirilamayan karakterleri (\r, \n, kontrol karakterleri)
 * bosluga cevirir ve sondaki bosluklari siler. Boylece banner tek satirda duzgun gorunur.
 */
static void banner_temizle(char *s)
{
    for (int i = 0; s[i] != '\0'; i++)
        if (s[i] < 32 || s[i] > 126)
            s[i] = ' ';

    int n = (int)strlen(s);
    while (n > 0 && s[n - 1] == ' ')
        s[--n] = '\0';
}

/*
 * TEK BIR PORTU TARAR ve sonucu "sonuc" yapisina yazar.
 * Ekrana bir sey yazdirmaz: yazdirma isini main en sonda, portlari sirayla yapar.
 */
static void portu_tara(struct in_addr ip, int port, struct sonuc *s)
{
    // Yeni bir TCP soketi olustur (AF_INET = IPv4, SOCK_STREAM = TCP).
    // Her port icin yeni soket gerekir: bir soket sadece bir baglanti denemesinde kullanilabilir.
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
    {
        s->durum = FILTRELI; // soket acilamadiysa portu degerlendiremiyoruz
        return;
    }

    // Baglanacagimiz adres: IP + port
    struct sockaddr_in hedef = {0};
    hedef.sin_family = AF_INET;
    hedef.sin_port = htons(port); // port numarasini ag bayt sirasina cevir
    hedef.sin_addr = ip;

    // TIMEOUT: cevap vermeyen portta en fazla 0.5 saniye bekle.
    // Ayarlanmazsa Linux cevap gelmeyen portta ~2 dakika bekler.
    // socket()'ten SONRA ve connect()'ten ONCE yapilmali.
    struct timeval sure = { .tv_sec = 0, .tv_usec = 500000 };
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sure, sizeof(sure));

    if (connect(sock, (struct sockaddr *)&hedef, sizeof(hedef)) == 0)
    {
        // ACIK: baglanti kuruldu, bu portta bir servis dinliyor.
        s->durum = ACIK;

        // BANNER GRABBING: bazi servisler (SSH, FTP, SMTP...) baglanir baglanmaz
        // kendini tanitan bir mesaj gonderir, ornegin "SSH-2.0-OpenSSH_9.6".
        // Bu mesaj servisin turunu ve surumunu gosterir.
        // En fazla 1 saniye bekliyoruz (SO_RCVTIMEO = okuma timeout'u).
        // Mesaj gondermeyen servislerde (ornegin HTTP) banner bos kalir.
        struct timeval okuma_suresi = { .tv_sec = 1, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &okuma_suresi, sizeof(okuma_suresi));

        ssize_t n = recv(sock, s->banner, BANNER_BOYUTU - 1, 0);
        if (n > 0)
        {
            s->banner[n] = '\0'; // gelen veriyi C yazisina (string) cevir
            banner_temizle(s->banner);
        }
    }
    else if (errno == ECONNREFUSED)
    {
        // KAPALI: karsi taraf aninda "burada kimse yok" dedi (RST paketi)
        s->durum = KAPALI;
    }
    else
    {
        // FILTRELI: 0.5 saniyede hic cevap gelmedi.
        // Arada muhtemelen paketleri sessizce atan bir firewall var.
        s->durum = FILTRELI;
    }

    close(sock);
}

/*
 * HER THREAD'IN CALISTIRDIGI FONKSIYON.
 * pthread kurali: fonksiyon "void *" alir ve "void *" dondurur.
 *
 * ISI BOLME: Thread'ler portlari sirayla paylasir. 3 thread ve 1-9 portlari icin:
 *   thread 0 -> 1, 4, 7
 *   thread 1 -> 2, 5, 8
 *   thread 2 -> 3, 6, 9
 * Her port tam olarak bir thread'e duser, iki thread ayni portu taramaz.
 *
 * NEDEN KILIT (MUTEX) GEREKMIYOR?
 * Her thread sonuclar dizisinde SADECE kendi portlarinin kutusuna yazar.
 * Iki thread hic ayni yere yazmadigi icin yaris durumu (race condition) olusmaz.
 */
static void *thread_calistir(void *arg)
{
    struct thread_bilgisi *b = (struct thread_bilgisi *)arg;

    for (int port = b->bas + b->thread_no; port <= b->son; port += b->thread_sayisi)
        portu_tara(b->ip, port, &b->sonuclar[port - b->bas]);

    return NULL;
}

/* Su anki zamani saniye cinsinden dondurur (tarama suresini olcmek icin) */
static double simdi(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

int main(int argc, char *argv[])
{
    // 1) ARGUMAN SAYISI KONTROLU
    // Program adi + IP + baslangic + bitis = 4 arguman, thread sayisi istege bagli (5. arguman).
    // Bu kontrol argv'yi okumadan ONCE yapilmali, yoksa eksik argumanda program cokerdi.
    if (argc != 4 && argc != 5)
    {
        printf("KULLANIM: %s <IP> <BASLANGIC_PORT> <BITIS_PORT> [THREAD_SAYISI]\n", argv[0]);
        return 1;
    }

    // 2) PORTLARI SAYIYA CEVIR VE KONTROL ET
    int bas = atoi(argv[2]);
    int son = atoi(argv[3]);
    if (bas < 1 || son > 65535 || bas > son)
    {
        printf("Hata: port araligi 1-65535 arasinda olmali ve baslangic bitisten buyuk olmamali\n");
        return 1;
    }

    // 3) IP KONTROLU
    // inet_pton gecerli IP'de 1 dondurur. IP degismedigi icin bir kez burada kontrol ediyoruz.
    struct in_addr ip;
    if (inet_pton(AF_INET, argv[1], &ip) != 1)
    {
        printf("Hata: '%s' gecerli bir IP adresi degil\n", argv[1]);
        return 1;
    }

    // 4) THREAD SAYISI
    int thread_sayisi = (argc == 5) ? atoi(argv[4]) : VARSAYILAN_THREAD;
    if (thread_sayisi < 1 || thread_sayisi > EN_FAZLA_THREAD)
    {
        printf("Hata: thread sayisi 1-%d arasinda olmali\n", EN_FAZLA_THREAD);
        return 1;
    }
    int port_sayisi = son - bas + 1;
    if (thread_sayisi > port_sayisi)
        thread_sayisi = port_sayisi; // 5 port icin 100 thread acmanin anlami yok

    // 5) SONUC DIZISI
    // Her port icin bir kutu. calloc hepsini sifirla doldurur (durum = KAPALI, banner bos).
    struct sonuc *sonuclar = calloc(port_sayisi, sizeof(struct sonuc));
    struct thread_bilgisi *bilgiler = calloc(thread_sayisi, sizeof(struct thread_bilgisi));
    pthread_t *threadler = calloc(thread_sayisi, sizeof(pthread_t));
    if (sonuclar == NULL || bilgiler == NULL || threadler == NULL)
    {
        printf("Hata: bellek ayrilamadi\n");
        return 1;
    }

    printf("Hedef: %s | Portlar: %d-%d | Thread: %d\n\n", argv[1], bas, son, thread_sayisi);
    double baslangic = simdi();

    // 6) THREAD'LERI BASLAT: hepsi ayni anda calismaya baslar
    for (int i = 0; i < thread_sayisi; i++)
    {
        bilgiler[i] = (struct thread_bilgisi){
            .ip = ip, .bas = bas, .son = son,
            .thread_no = i, .thread_sayisi = thread_sayisi,
            .sonuclar = sonuclar,
        };
        pthread_create(&threadler[i], NULL, thread_calistir, &bilgiler[i]);
    }

    // 7) HEPSININ BITMESINI BEKLE
    // join olmasa main hemen biter ve program thread'ler isini bitirmeden kapanir.
    for (int i = 0; i < thread_sayisi; i++)
        pthread_join(threadler[i], NULL);

    double gecen = simdi() - baslangic;

    // 8) SONUCLARI SIRAYLA YAZDIR
    // Thread'ler karisik sirayla bitirir. Sonuclari dizide topladigimiz icin
    // burada portlari kucukten buyuge duzgun bir sirayla yazdirabiliyoruz.
    //
    // getservbyport thread-safe DEGILDIR (sonucu herkesin ortak kullandigi bir alana yazar).
    // Bu yuzden onu thread'lerin icinde degil, burada, tek thread'de cagiriyoruz.
    //
    // Sadece acik portlari listeliyoruz; kapali ve filtreli portlarin sadece sayisini veriyoruz.
    int acik = 0, filtreli = 0;
    printf("%-10s %-14s %s\n", "PORT", "SERVIS", "BANNER");
    for (int i = 0; i < port_sayisi; i++)
    {
        int port = bas + i;
        if (sonuclar[i].durum == ACIK)
        {
            struct servent *servis = getservbyport(htons(port), "tcp");
            char port_yazi[16];
            snprintf(port_yazi, sizeof(port_yazi), "%d/tcp", port);

            // NULL kontrolu: port /etc/services'ta yoksa servis NULL olur,
            // servis->s_name okumak programi cokertirdi.
            printf("%-10s %-14s %s\n", port_yazi,
                   servis != NULL ? servis->s_name : "bilinmiyor",
                   sonuclar[i].banner);
            acik++;
        }
        else if (sonuclar[i].durum == FILTRELI)
        {
            filtreli++;
        }
    }

    printf("\nTarama bitti: %d port, %d acik, %d kapali, %d filtreli (%.2f sn)\n",
           port_sayisi, acik, port_sayisi - acik - filtreli, filtreli, gecen);

    // 9) AYRILAN BELLEGI GERI VER
    free(sonuclar);
    free(bilgiler);
    free(threadler);
    return 0;
}