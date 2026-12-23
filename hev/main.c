// Runs hev-socks5-tunnel with a network device that someone else has opened:
//   hev <settings> <number of the device's file>

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "hev-main.h"

static void stop(int number) {
    (void) number;
    hev_socks5_tunnel_quit();
}

int main(int count, char **arguments) {
    if (count != 3) return 2;
    signal(SIGTERM, stop);
    const char *settings = arguments[1];
    return hev_socks5_tunnel_main_from_str((const unsigned char *) settings, strlen(settings), atoi(arguments[2])) < 0;
}
