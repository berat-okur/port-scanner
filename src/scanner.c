#include <errno.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/time.h>

int main(int argc, char *argv[])
{
    // 1) Argüman sayısı kontrolü
    if (argc != 4)
    {
        printf("KULLANIM: %s <IP> <BASLANGIC_PORT> <BITIS_PORT>\n", argv[0]);
        return 1;
    }

    // 2) Portları değişkenlere al
    int bas = atoi(argv[2]);
    int son = atoi(argv[3]);

    // 3) Port kontrolü
    if (bas < 1 || son > 65535 || bas > son)
    {
        printf("Hata: port araligi 1-65535 arasinda olmali ve baslangic bitisten buyuk olmamali\n");
        return 1;
    }

    // 4) IP kontrolü
    struct in_addr ip;
    if (inet_pton(AF_INET, argv[1], &ip) != 1)
    {
        printf("Hata: '%s' gecerli bir IP adresi degil\n", argv[1]);
        return 1;
    }

    // 5) Tarama döngüsü
    for (int port = bas; port <= son; port++)
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);

        struct sockaddr_in hedef = {0};
        hedef.sin_family = AF_INET;
        hedef.sin_port = htons(port);
        hedef.sin_addr = ip; // IP 4. adımda zaten kontrol edilip çevrildi

        struct timeval sure;
        sure.tv_sec = 0;       // saniye
        sure.tv_usec = 500000; // mikrosaniye (500000 = 0.5 saniye)
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sure, sizeof(sure));

        if (connect(sock, (struct sockaddr *)&hedef, sizeof(hedef)) == 0)
            printf("Port %d ACIK\n", port); // ACIK PORT UZERINDE BIR SERVISIN DINLENDIGI PORTTUR.
        else if (errno == ECONNREFUSED)
            printf("Port %d KAPALI\n", port);
        else
            printf("Port %d FILTRELI\n", port);

        close(sock);
    }

    return 0;
}