/*
 * port-scanner - Basit TCP connect port tarayici (C, Linux)
 *
 * Kullanim: ./portscanner <IP> <BASLANGIC_PORT> <BITIS_PORT>
 * Ornek:    ./portscanner 127.0.0.1 1 1024
 *
 * UYARI: Sadece kendi sistemlerini veya izin aldigin sistemleri tara.
 */

#include <errno.h>      // errno, ECONNREFUSED: connect() neden basarisiz oldu?
#include <stdio.h>      // printf
#include <stdlib.h>     // atoi: yaziyi sayiya cevirir
#include <arpa/inet.h>  // inet_pton, htons: IP ve port cevirileri
#include <sys/socket.h> // socket, connect, setsockopt
#include <sys/time.h>   // struct timeval: timeout suresi
#include <netdb.h>      // getservbyport: port numarasindan servis adi
#include <unistd.h>     // close: soketi kapatir

/*
 * TEK BIR PORTU TARAR ve sonucu ekrana yazar.
 *
 * Bu kod eskiden main'deki dongunun icindeydi. Ayri bir fonksiyona tasidik, cunku:
 *   - main daha kisa ve okunakli oluyor (dongu tek satira indi)
 *   - ileride thread'ler bu fonksiyonu calistiracak: bir thread'e
 *     "su fonksiyonu calistir" diyebilmek icin isin bir fonksiyonda olmasi gerekir
 *
 * main'den ONCE yazilmali: derleyici dosyayi yukaridan asagiya okur,
 * main icinde portu_tara'yi gordugunde onu onceden taniyor olmali.
 *
 * Parametreler:
 *   ip   - taranacak IP adresi (main'de zaten kontrol edilip cevrildi)
 *   port - taranacak port numarasi
 *
 * void: fonksiyon bir deger dondurmuyor, sonucu kendisi yazdiriyor.
 */
void portu_tara(struct in_addr ip, int port)
{
    // Yeni bir TCP soketi olustur.
    // Her port icin yeni soket gerekir: bir soket sadece bir baglanti denemesinde kullanilabilir.
    int sock = socket(AF_INET, SOCK_STREAM, 0); // AF_INET = IPv4, SOCK_STREAM = TCP

    // Baglanacagimiz adres: IP + port
    struct sockaddr_in hedef = {0};
    hedef.sin_family = AF_INET;
    hedef.sin_port = htons(port); // port numarasini ag bayt sirasina cevir
    hedef.sin_addr = ip;          // IP main'de zaten kontrol edilip cevrildi

    // TIMEOUT: cevap vermeyen portta en fazla 0.5 saniye bekle.
    // Ayarlanmazsa Linux cevap gelmeyen portta ~2 dakika bekler.
    // socket()'ten SONRA (ayarlanacak soket olmali) ve
    // connect()'ten ONCE (ayar baglanti denemesinde gecerli olmali) yapilmali.
    struct timeval sure;
    sure.tv_sec = 0;       // saniye
    sure.tv_usec = 500000; // mikrosaniye (500000 = 0.5 saniye)
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sure, sizeof(sure));

    // Baglanmayi dene ve sonuca gore portun durumunu yazdir
    if (connect(sock, (struct sockaddr *)&hedef, sizeof(hedef)) == 0)
    {
        // ACIK: baglanti kuruldu, bu portta bir servis dinliyor.
        // /etc/services dosyasinda bu portun bilinen bir servis adi var mi?
        struct servent *servis = getservbyport(htons(port), "tcp");

        // Bulunamazsa servis NULL olur. NULL'in icini (servis->s_name)
        // okumaya calismak programi cokertir, o yuzden once kontrol ediyoruz.
        if (servis != NULL)
            printf("Port %d ACIK (%s)\n", port, servis->s_name);
        else
            printf("Port %d ACIK (bilinmiyor)\n", port);
    }
    else if (errno == ECONNREFUSED)
    {
        // KAPALI: karsi taraf aninda "burada kimse yok" dedi (RST paketi)
        printf("Port %d KAPALI\n", port);
    }
    else
    {
        // FILTRELI: 0.5 saniyede hic cevap gelmedi.
        // Arada muhtemelen paketleri sessizce atan bir firewall var.
        printf("Port %d FILTRELI\n", port);
    }

    // Soketi kapat, bir sonraki port icin yenisini acacagiz
    close(sock);
}

int main(int argc, char *argv[])
{
    // 1) ARGUMAN SAYISI KONTROLU
    // Program adi + IP + baslangic + bitis = 4 arguman olmali.
    // Bu kontrol argv[1], argv[2], argv[3]'u okumadan ONCE yapilmali,
    // yoksa eksik argumanda program cokerdi.
    if (argc != 4)
    {
        printf("KULLANIM: %s <IP> <BASLANGIC_PORT> <BITIS_PORT>\n", argv[0]);
        return 1; // 1 = hata ile cikis
    }

    // 2) PORTLARI SAYIYA CEVIR
    // argv'deki her sey yazidir ("80" gibi), atoi ile sayiya ceviriyoruz.
    int bas = atoi(argv[2]);
    int son = atoi(argv[3]);

    // 3) PORT ARALIGI KONTROLU
    // Gecerli portlar 1-65535 arasidir ve baslangic bitisten buyuk olamaz.
    if (bas < 1 || son > 65535 || bas > son)
    {
        printf("Hata: port araligi 1-65535 arasinda olmali ve baslangic bitisten buyuk olmamali\n");
        return 1;
    }

    // 4) IP KONTROLU
    // inet_pton "127.0.0.1" yazisini bilgisayarin anladigi sayiya cevirir.
    // Basariliysa 1 doner. Gecersiz IP'de 0 doner, o zaman programi durdururuz.
    // IP degismedigi icin bunu dongude degil, bir kez burada yapiyoruz.
    struct in_addr ip;
    if (inet_pton(AF_INET, argv[1], &ip) != 1)
    {
        printf("Hata: '%s' gecerli bir IP adresi degil\n", argv[1]);
        return 1;
    }

    // 5) TARAMA DONGUSU: her port icin portu_tara fonksiyonunu cagir.
    // Butun is fonksiyonun icinde oldugu icin dongu tek satira indi.
    for (int port = bas; port <= son; port++)
    {
        portu_tara(ip, port);
    }

    return 0; // 0 = basariyla bitti
}