#ifndef CLOUDSSH_PEER_H
#define CLOUDSSH_PEER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct CloudSSHPeer CloudSSHPeer;

enum {
    CLOUDSSH_PEER_SDP_LIMIT = 12288,
    CLOUDSSH_PEER_FRAME_LIMIT = 16384,
    CLOUDSSH_PEER_TEXT_LIMIT = 192
};

/* One reliable, ordered Connector channel. use_stun adds the built-in STUN servers. */
CloudSSHPeer *cloudssh_peer_create(bool use_stun);
bool cloudssh_peer_start(CloudSSHPeer *peer);

/* Positive byte count (excluding the NUL), 0 while gathering, -1 on failure. */
int32_t cloudssh_peer_offer(CloudSSHPeer *peer, char *out, size_t capacity);
bool cloudssh_peer_set_answer(CloudSSHPeer *peer, const char *sdp, size_t count);
bool cloudssh_peer_has_direct_path(CloudSSHPeer *peer);

/* Positive byte count on acceptance, 0 if temporarily blocked, -1 on failure. */
int32_t cloudssh_peer_send(CloudSSHPeer *peer, const uint8_t *data, size_t count, bool text);

/* One receiver. Positive byte count for a complete message, 0 on timeout, -1 on failure.
 * The buffer must hold CLOUDSSH_PEER_FRAME_LIMIT bytes. Text is returned without a NUL. */
int32_t cloudssh_peer_receive(CloudSSHPeer *peer, uint8_t *out, size_t capacity, bool *text, uint32_t wait_ms);

/* stop() wakes a waiting receiver. Destroy after concurrent public API calls have returned. */
void cloudssh_peer_stop(CloudSSHPeer *peer);
void cloudssh_peer_destroy(CloudSSHPeer *peer);

/* Bytes queued for reading at an attached stream endpoint, or -1 on failure. */
int32_t cloudssh_peer_socket_pending(int32_t fd);

#endif
