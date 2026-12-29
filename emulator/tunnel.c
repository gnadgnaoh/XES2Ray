// One end of a VPN without any secrets: tunnel <device> <address> <port> [user]
// With a user it is an app on the phone, whose packets go to the server at this address. Without one it is that server.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// Android sets this for the sockets of an app with a VPN, so that they do not lead into it again.
#define PROTECTED 0x20000
// Old versions of Android only let this group use the network.
#define INTERNET 3003

static int must(int result, const char *what) {
    if (result < 0) {
        perror(what);
        exit(1);
    }
    return result;
}

int main(int count, char **words) {
    if (count < 4) return 2;
    int is_app = count > 4;
    struct ifreq request = { .ifr_flags = IFF_TUN | IFF_NO_PI };
    strncpy(request.ifr_name, words[1], IFNAMSIZ - 1);
    int device = must(open(is_app ? "/dev/tun" : "/dev/net/tun", O_RDWR), "no device");
    must(ioctl(device, TUNSETIFF, &request), "no such device");

    struct sockaddr_in other = { .sin_family = AF_INET, .sin_port = htons(atoi(words[3])) };
    inet_pton(AF_INET, words[2], &other.sin_addr);
    int user = is_app ? atoi(words[4]) : 0;
    if (is_app) {
        gid_t group = INTERNET;
        must(setgroups(1, &group), "no group");
        must(setresgid(user, user, user), "no group of its own");
        // The kernel remembers who has made a socket. Only root may mark it.
        must(seteuid(user), "no other user");
    }
    int out = must(socket(AF_INET, SOCK_DGRAM, 0), "no socket");
    if (is_app) {
        int mark = PROTECTED;
        must(seteuid(0), "no way back");
        must(setsockopt(out, SOL_SOCKET, SO_MARK, &mark, sizeof mark), "no mark");
        must(setresuid(user, user, user), "no user");
    } else {
        must(bind(out, (struct sockaddr *) &other, sizeof other), "no port");
        other.sin_port = 0;
    }
    puts("ready");
    fflush(stdout);
    must(daemon(1, 0), "no daemon");

    struct pollfd both[] = { { device, POLLIN, 0 }, { out, POLLIN, 0 } };
    char packet[2000];
    for (;;) {
        must(poll(both, 2, -1), "no events");
        if (both[0].revents) {
            ssize_t size = read(device, packet, sizeof packet);
            // The device is gone.
            if (size < 0) return 0;
            if (other.sin_port) sendto(out, packet, size, 0, (struct sockaddr *) &other, sizeof other);
        }
        if (both[1].revents) {
            struct sockaddr_in from;
            socklen_t length = sizeof from;
            // Errors are about packets that got lost, and the next one may get through.
            ssize_t size = recvfrom(out, packet, sizeof packet, 0, (struct sockaddr *) &from, &length);
            if (size > 0 && write(device, packet, size) > 0 && !is_app) other = from;
        }
    }
}
