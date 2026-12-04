#include "CloudSSHRDP.h"

#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int nibble(unsigned char byte) {
    if ('0' <= byte && byte <= '9') return byte - '0';
    if ('a' <= byte && byte <= 'f') return byte - 'a' + 10;
    return -1;
}

static bool decode_hash(const char *hex, uint8_t hash[32]) {
    if (strlen(hex) != 64) return false;
    for (size_t i = 0; i < 32; i++) {
        int first = nibble((unsigned char)hex[i * 2]);
        int second = nibble((unsigned char)hex[i * 2 + 1]);
        if (first < 0 || second < 0) return false;
        hash[i] = (uint8_t)(first * 16 + second);
    }
    return true;
}

static void unexpected_frame(void *context, const uint8_t *pixels, uint32_t width, uint32_t height, uint32_t stride) {
    (void)context;
    (void)pixels;
    (void)width;
    (void)height;
    (void)stride;
    fputs("A negotiation fixture must not draw a desktop frame.\n", stderr);
    exit(1);
}

static void *relay_fixture(void *context) {
    int *fds = context;
    struct pollfd events[2] = { { .fd = fds[0], .events = POLLIN }, { .fd = fds[1], .events = POLLIN } };
    while (poll(events, 2, 15000) > 0) {
        bool closed = false;
        for (size_t i = 0; i < 2 && !closed; i++) {
            if (events[i].revents == 0) continue;
            uint8_t bytes[16384];
            ssize_t received = recv(events[i].fd, bytes, sizeof(bytes), 0);
            closed = received <= 0;
            for (ssize_t offset = 0; offset < received;) {
                ssize_t sent = send(events[1 - i].fd, bytes + offset, (size_t)(received - offset), 0);
                if (sent <= 0) { closed = true; break; }
                offset += sent;
            }
        }
        if (closed) break;
    }
    close(fds[0]);
    close(fds[1]);
    return NULL;
}

static bool attach_fixture(CloudSSHRDP *client, uint16_t port, int relay[2], pthread_t *thread) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return false;
    int peer = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(port),
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int suppress_sigpipe = 1;
    bool started = false;
    if (peer >= 0 && setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &suppress_sigpipe, sizeof(suppress_sigpipe)) == 0 &&
        setsockopt(pair[1], SOL_SOCKET, SO_NOSIGPIPE, &suppress_sigpipe, sizeof(suppress_sigpipe)) == 0 &&
        !cloudssh_rdp_use_stream_fd(client, peer) && connect(peer, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        cloudssh_rdp_use_stream_fd(client, pair[0]) && !cloudssh_rdp_use_stream_fd(client, pair[0])) {
        relay[0] = pair[1];
        relay[1] = peer;
        started = pthread_create(thread, NULL, relay_fixture, relay) == 0;
    }
    close(pair[0]);
    if (!started) {
        close(pair[1]);
        if (peer >= 0) close(peer);
    }
    return started;
}

static void *cancel_observation(void *context) {
    usleep(300000);
    cloudssh_rdp_stop(context);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "ready") == 0) return 0;
    bool attached = argc == 5 && strcmp(argv[4], "socketpair") == 0;
    if (argc != 4 && !attached) return 2;
    char *end = NULL;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (end == argv[1] || *end || port < 1 || port > UINT16_MAX) return 2;
    uint8_t hash[32];
    if (!decode_hash(argv[2], hash)) return 2;
    bool reject = strcmp(argv[3], "reject") == 0;
    bool observe = strcmp(argv[3], "observe") == 0;
    bool observe_tls_only = strcmp(argv[3], "observe-tls-only") == 0;
    bool timeout = strcmp(argv[3], "observe-timeout") == 0;
    bool cancel = strcmp(argv[3], "observe-cancel") == 0;
    bool probe = observe || observe_tls_only || timeout || cancel;
    if (!probe && !reject && strcmp(argv[3], "match") != 0 && strcmp(argv[3], "tls-only") != 0) return 2;

    CloudSSHRDPConfiguration options = {
        .host = attached ? "socketpair-fixture.invalid" : "127.0.0.1",
        .port = attached ? 3389 : (uint16_t)port, .leaf_sha256 = hash,
        .username = "fixture-user", .domain = "", .password = "synthetic test credential",
        .width = 1280, .height = 800,
    };
    CloudSSHRDP *client = probe ? cloudssh_rdp_create_probe(options.host, options.port) : cloudssh_rdp_create(&options);
    if (!client) return 3;
    pthread_t thread;
    int relay[2];
    if (attached && !attach_fixture(client, (uint16_t)port, relay, &thread)) {
        cloudssh_rdp_destroy(client);
        return 5;
    }
    uint32_t error;
    uint8_t observed[32] = { 0 };
    CloudSSHRDPResult result;
    if (probe) {
        pthread_t stop;
        if (cancel && pthread_create(&stop, NULL, cancel_observation, client) != 0) {
            cloudssh_rdp_destroy(client);
            if (attached) pthread_join(thread, NULL);
            return 6;
        }
        result = cloudssh_rdp_observe(client, timeout ? 800 : 5000, observed, &error);
        if (cancel) pthread_join(stop, NULL);
    } else {
        result = cloudssh_rdp_run(client, NULL, unexpected_frame, &error);
    }
    cloudssh_rdp_destroy(client);
    if (attached) pthread_join(thread, NULL);
    CloudSSHRDPResult expected = CLOUDSSH_RDP_FAILED;
    if (reject) expected = CLOUDSSH_RDP_CERTIFICATE_REJECTED;
    if (observe) expected = CLOUDSSH_RDP_CERTIFICATE_OBSERVED;
    if (timeout) expected = CLOUDSSH_RDP_TIMED_OUT;
    if (cancel) expected = CLOUDSSH_RDP_CANCELLED;
    const uint8_t zero[32] = { 0 };
    if (result != expected || memcmp(observed, observe ? hash : zero, sizeof(observed)) != 0) {
        fprintf(stderr, "Unexpected FreeRDP result %d (0x%08x)\n", result, error);
        return 4;
    }
    return 0;
}
