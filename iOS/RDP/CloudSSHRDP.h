#ifndef CLOUDSSH_RDP_H
#define CLOUDSSH_RDP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct CloudSSHRDP CloudSSHRDP;

typedef struct {
    const char *host;
    uint16_t port;
    const uint8_t *leaf_sha256; /* Exactly 32 bytes, decoded from the CloudSSH profile. */
    const char *username;
    const char *domain;
    const char *password;
    uint32_t width;
    uint32_t height;
} CloudSSHRDPConfiguration;

typedef enum {
    CLOUDSSH_RDP_CLOSED,
    CLOUDSSH_RDP_CANCELLED,
    CLOUDSSH_RDP_CERTIFICATE_REJECTED,
    CLOUDSSH_RDP_FAILED,
    CLOUDSSH_RDP_CERTIFICATE_OBSERVED,
    CLOUDSSH_RDP_TIMED_OUT
} CloudSSHRDPResult;

typedef void (*CloudSSHRDPFrame)(void *context, const uint8_t *bgra, uint32_t width, uint32_t height,
                                uint32_t stride);

typedef struct {
    uint32_t width, height;
    bool display_control_ready;
    uint64_t first_frame_ms, frames, layouts_sent, inputs_sent, inputs_dropped;
    uint32_t windows_rtt_ms;
    bool has_windows_rtt;
} CloudSSHRDPStatistics;

bool cloudssh_rdp_leaf_sha256(const uint8_t *pem_chain, size_t length, uint8_t digest[32]);
CloudSSHRDP *cloudssh_rdp_create(const CloudSSHRDPConfiguration *configuration);
CloudSSHRDP *cloudssh_rdp_create_probe(const char *host, uint16_t port);
/* Call once before run() or observe(). The engine duplicates the stream; the caller still owns fd. */
bool cloudssh_rdp_use_stream_fd(CloudSSHRDP *session, int fd);

/* Run once on a background thread. A frame view is valid only for the duration of its callback. */
CloudSSHRDPResult cloudssh_rdp_run(CloudSSHRDP *session, void *context, CloudSSHRDPFrame frame, uint32_t *error);

/* Probe once on a background thread. The digest is only written for CERTIFICATE_OBSERVED.
 * The TLS callback always terminates the connection before NLA credentials can be sent. */
CloudSSHRDPResult cloudssh_rdp_observe(CloudSSHRDP *session, uint32_t timeout_ms, uint8_t digest[32], uint32_t *error);

/* May be called while run() or observe() is active. Destroy once outstanding calls return. */
void cloudssh_rdp_stop(CloudSSHRDP *session);
bool cloudssh_rdp_mouse(CloudSSHRDP *session, uint16_t flags, uint16_t x, uint16_t y);
bool cloudssh_rdp_key(CloudSSHRDP *session, uint16_t scancode, bool down);
/* Queue a keyboard shortcut as one batch. Already held keys are left pressed. */
bool cloudssh_rdp_key_chord(CloudSSHRDP *session, const uint16_t *scancodes, size_t count);
bool cloudssh_rdp_text(CloudSSHRDP *session, const uint16_t *units, size_t count);
/* A zero size cancels any unsent viewport update; dimensions describe the unzoomed viewport. */
void cloudssh_rdp_set_viewport(CloudSSHRDP *session, uint32_t width, uint32_t height);
bool cloudssh_rdp_statistics(CloudSSHRDP *session, CloudSSHRDPStatistics *statistics);
void cloudssh_rdp_destroy(CloudSSHRDP *session);

enum {
    CLOUDSSH_RDP_MOUSE_MOVE = 0x0800,
    CLOUDSSH_RDP_MOUSE_LEFT = 0x1000,
    CLOUDSSH_RDP_MOUSE_RIGHT = 0x2000,
    CLOUDSSH_RDP_MOUSE_DOWN = 0x8000,
    CLOUDSSH_RDP_MOUSE_WHEEL = 0x0200
};

#endif
