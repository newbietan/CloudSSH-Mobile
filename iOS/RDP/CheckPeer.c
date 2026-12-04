#include "CloudSSHPeer.h"

#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { TEST_FRAMES = 128 };

static bool exchange(int fd, void *buffer, size_t count, bool write) {
    uint8_t *bytes = buffer;
    for (size_t offset = 0; offset < count;) {
        ssize_t done = write ? send(fd, bytes + offset, count - offset, 0) : recv(fd, bytes + offset, count - offset, 0);
        if (done <= 0) return false;
        offset += (size_t)done;
    }
    return true;
}

static bool set_answer(CloudSSHPeer *peer, uint16_t port, bool reject) {
    char offer[CLOUDSSH_PEER_SDP_LIMIT + 1];
    int32_t count = 0;
    for (int attempt = 0; attempt < 1000 && count == 0; attempt++) {
        count = cloudssh_peer_offer(peer, offer, sizeof(offer));
        if (count == 0) usleep(5000);
    }
    if (count <= 0) return false;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    const struct timeval timeout = { .tv_sec = 10 };
    int suppress_sigpipe = 1;
    uint32_t size = htonl((uint32_t)count);
    char answer[CLOUDSSH_PEER_SDP_LIMIT + 1];
    bool received = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &suppress_sigpipe, sizeof(suppress_sigpipe)) == 0 &&
        connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        exchange(fd, &size, sizeof(size), true) && exchange(fd, offer, (size_t)count, true) &&
        exchange(fd, &size, sizeof(size), false) && ntohl(size) < sizeof(answer) &&
        exchange(fd, answer, ntohl(size), false);
    close(fd);
    if (!received) return false;
    size_t answer_size = (size_t)ntohl(size);
    answer[answer_size] = 0;

    const char relay[] = "\r\na=candidate:3 1 UDP 1234 127.0.0.1 1337 typ relay\r\n";
    if (answer_size + sizeof(relay) <= sizeof(answer)) {
        memcpy(answer + answer_size, relay, sizeof(relay));
        if (cloudssh_peer_set_answer(peer, answer, answer_size + sizeof(relay) - 1)) return false;
        answer[answer_size] = 0;
    }
    if (reject) {
        const char prefix[] = "a=fingerprint:sha-256 ";
        char *hash = strstr(answer, prefix);
        if (!hash) return false;
        hash += sizeof(prefix) - 1;
        *hash = *hash == '0' ? '1' : '0';
    }
    return cloudssh_peer_set_answer(peer, answer, answer_size);
}

static int32_t receive(CloudSSHPeer *peer, uint8_t *buffer, bool *text) {
    for (int attempt = 0; attempt < 10; attempt++) {
        int32_t size = cloudssh_peer_receive(peer, buffer, CLOUDSSH_PEER_FRAME_LIMIT, text, 1000);
        if (size != 0) return size;
    }
    return 0;
}

static bool check_frames(CloudSSHPeer *peer, bool reject) {
    const char ready[] = "{\"type\":\"direct_ready\",\"local\":\"host\",\"remote\":\"host\"}";
    uint8_t bytes[CLOUDSSH_PEER_FRAME_LIMIT], echoed[CLOUDSSH_PEER_FRAME_LIMIT];
    bool text;
    int32_t count = receive(peer, echoed, &text);
    if (reject) return count < 0 && !cloudssh_peer_has_direct_path(peer);
    if (count != (int32_t)(sizeof(ready) - 1) || !text || memcmp(ready, echoed, sizeof(ready) - 1) ||
        !cloudssh_peer_has_direct_path(peer)) return false;

    for (int frame = 0; frame < TEST_FRAMES; frame++) {
        for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = (uint8_t)((i + (size_t)frame) % 251);
        if (cloudssh_peer_send(peer, bytes, sizeof(bytes), false) != (int32_t)sizeof(bytes) ||
            receive(peer, echoed, &text) != (int32_t)sizeof(echoed) || text || memcmp(bytes, echoed, sizeof(bytes))) return false;
    }
    const uint8_t ping[] = "{\"type\":\"ping\",\"id\":1}";
    const char pong[] = "{\"type\":\"pong\",\"id\":1}";
    return cloudssh_peer_send(peer, ping, sizeof(ping) - 1, true) == (int32_t)(sizeof(ping) - 1) &&
           receive(peer, echoed, &text) == (int32_t)(sizeof(pong) - 1) && text && !memcmp(echoed, pong, sizeof(pong) - 1);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "ready") == 0) return 0;
    if (argc != 3) return 2;
    char *end = NULL;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (end == argv[1] || *end || port == 0 || port > UINT16_MAX) return 2;
    bool reject = strcmp(argv[2], "reject") == 0;
    CloudSSHPeer *peer = cloudssh_peer_create(false);
    if (!peer) { fputs("Could not initialize native peer.\n", stderr); return 3; }
    bool connected = cloudssh_peer_start(peer) && set_answer(peer, (uint16_t)port, reject);
    bool passed = connected && check_frames(peer, reject);
    cloudssh_peer_destroy(peer);
    if (!passed) fprintf(stderr, "Native peer fixture failed at %s.\n", connected ? "data channel" : "offer/answer");
    return passed ? 0 : 4;
}
