#include "CloudSSHPeer.h"

#include <rtc/rtc.h>

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>

enum {
    BYTE_LIMIT = 1024 * 1024 + CLOUDSSH_PEER_FRAME_LIMIT,
    PACKET_LIMIT = 1024,
    GATHER_LIMIT_MS = 3500,
    RECEIVE_LIMIT_MS = 1000,
    CANDIDATE_CAPACITY = 768
};

typedef struct Packet {
    struct Packet *next;
    size_t count;
    bool text;
    uint8_t bytes[];
} Packet;

struct CloudSSHPeer {
    int pc, channel;
    pthread_mutex_t lock, signal_lock;
    pthread_cond_t activity;
    bool stopped, gathered, started, answered, transport_closed;
    uint64_t started_at;
    Packet *head, *tail;
    size_t queued_bytes, queued_packets;
    struct CloudSSHPeer *next;
};

/* Delayed library callbacks carry an ID and a process-lifetime marker. Looking up the
 * ID while holding this lock keeps callbacks from retaining a freed peer pointer. */
static pthread_mutex_t registry_lock = PTHREAD_MUTEX_INITIALIZER;
static CloudSSHPeer *registry;
static char callback_marker;
static pthread_once_t logging_once = PTHREAD_ONCE_INIT;

static void disable_logging(void) { rtcInitLogger(RTC_LOG_NONE, NULL); }

static uint64_t monotonic_ms(void) {
    struct timespec now = { 0 };
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

static CloudSSHPeer *find_peer(int id) {
    for (CloudSSHPeer *peer = registry; peer; peer = peer->next) {
        if (peer->pc == id || peer->channel == id) return peer;
    }
    return NULL;
}

static void mark_stopped(CloudSSHPeer *peer) {
    pthread_mutex_lock(&peer->lock);
    peer->stopped = true;
    pthread_cond_broadcast(&peer->activity);
    pthread_mutex_unlock(&peer->lock);
}

static bool is_stopped(CloudSSHPeer *peer) {
    pthread_mutex_lock(&peer->lock);
    bool stopped = peer->stopped;
    pthread_mutex_unlock(&peer->lock);
    return stopped;
}

static void channel_closed(int id, void *marker) {
    (void)marker;
    pthread_mutex_lock(&registry_lock);
    CloudSSHPeer *peer = find_peer(id);
    if (peer) mark_stopped(peer);
    pthread_mutex_unlock(&registry_lock);
}

static void channel_failed(int id, const char *error, void *marker) {
    (void)error;
    channel_closed(id, marker);
}

static void peer_state(int id, rtcState state, void *marker) {
    if (state == RTC_DISCONNECTED || state == RTC_FAILED || state == RTC_CLOSED) channel_closed(id, marker);
}

static void gathering_state(int id, rtcGatheringState state, void *marker) {
    (void)marker;
    if (state != RTC_GATHERING_COMPLETE) return;
    pthread_mutex_lock(&registry_lock);
    CloudSSHPeer *peer = find_peer(id);
    if (peer) {
        pthread_mutex_lock(&peer->lock);
        peer->gathered = true;
        pthread_mutex_unlock(&peer->lock);
    }
    pthread_mutex_unlock(&registry_lock);
}

static void channel_message(int id, const char *bytes, int size, void *marker) {
    (void)marker;
    bool text = size < 0;
    size_t count = text ? (size_t)(-(int64_t)size - 1) : (size_t)size;
    bool valid = bytes && count > 0 && count <= (text ? CLOUDSSH_PEER_TEXT_LIMIT : CLOUDSSH_PEER_FRAME_LIMIT) &&
                 (!text || !memchr(bytes, 0, count));
    pthread_mutex_lock(&registry_lock);
    CloudSSHPeer *peer = find_peer(id);
    if (peer) {
        pthread_mutex_lock(&peer->lock);
        if (!peer->stopped) {
            Packet *packet = valid && peer->queued_packets < PACKET_LIMIT && count <= BYTE_LIMIT - peer->queued_bytes ?
                malloc(sizeof(Packet) + count) : NULL;
            if (packet) {
                *packet = (Packet){ .count = count, .text = text };
                memcpy(packet->bytes, bytes, count);
                if (peer->tail) peer->tail->next = packet;
                else peer->head = packet;
                peer->tail = packet;
                peer->queued_packets++;
                peer->queued_bytes += count;
            } else peer->stopped = true;
            pthread_cond_signal(&peer->activity);
        }
        pthread_mutex_unlock(&peer->lock);
    }
    pthread_mutex_unlock(&registry_lock);
}

CloudSSHPeer *cloudssh_peer_create(bool use_stun) {
    if (pthread_once(&logging_once, disable_logging) != 0) return NULL;
    CloudSSHPeer *peer = calloc(1, sizeof(*peer));
    if (!peer) return NULL;
    peer->pc = -1;
    peer->channel = -1;
    if (pthread_mutex_init(&peer->lock, NULL) != 0) { free(peer); return NULL; }
    if (pthread_mutex_init(&peer->signal_lock, NULL) != 0) {
        pthread_mutex_destroy(&peer->lock);
        free(peer);
        return NULL;
    }
    if (pthread_cond_init(&peer->activity, NULL) != 0) {
        pthread_mutex_destroy(&peer->signal_lock);
        pthread_mutex_destroy(&peer->lock);
        free(peer);
        return NULL;
    }

    const char *stun[] = { "stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:53" };
    rtcConfiguration configuration = {
        .iceServers = use_stun ? stun : NULL, .iceServersCount = use_stun ? 2 : 0,
        .disableAutoNegotiation = true, .maxMessageSize = CLOUDSSH_PEER_FRAME_LIMIT
    };
    peer->pc = rtcCreatePeerConnection(&configuration);
    if (peer->pc >= 0) peer->channel = rtcCreateDataChannel(peer->pc, "cloudssh-rdp-peer-v2");
    if (peer->channel < 0) { cloudssh_peer_destroy(peer); return NULL; }

    pthread_mutex_lock(&registry_lock);
    peer->next = registry;
    registry = peer;
    pthread_mutex_unlock(&registry_lock);
    rtcSetUserPointer(peer->pc, &callback_marker);
    rtcSetUserPointer(peer->channel, &callback_marker);
    if (rtcSetStateChangeCallback(peer->pc, peer_state) != RTC_ERR_SUCCESS ||
        rtcSetGatheringStateChangeCallback(peer->pc, gathering_state) != RTC_ERR_SUCCESS ||
        rtcSetClosedCallback(peer->channel, channel_closed) != RTC_ERR_SUCCESS ||
        rtcSetErrorCallback(peer->channel, channel_failed) != RTC_ERR_SUCCESS ||
        rtcSetMessageCallback(peer->channel, channel_message) != RTC_ERR_SUCCESS) {
        cloudssh_peer_destroy(peer);
        return NULL;
    }
    return peer;
}

bool cloudssh_peer_start(CloudSSHPeer *peer) {
    if (!peer) return false;
    pthread_mutex_lock(&peer->signal_lock);
    bool started = !peer->started && !is_stopped(peer) && rtcSetLocalDescription(peer->pc, "offer") == RTC_ERR_SUCCESS;
    if (started) {
        peer->started = true;
        peer->started_at = monotonic_ms();
    }
    pthread_mutex_unlock(&peer->signal_lock);
    return started;
}

int32_t cloudssh_peer_offer(CloudSSHPeer *peer, char *out, size_t capacity) {
    if (!peer || !out || capacity < CLOUDSSH_PEER_SDP_LIMIT + 1) return -1;
    pthread_mutex_lock(&peer->signal_lock);
    pthread_mutex_lock(&peer->lock);
    bool stopped = peer->stopped;
    bool gathered = peer->gathered;
    pthread_mutex_unlock(&peer->lock);
    int result = 0;
    if (stopped || !peer->started) result = -1;
    else if (gathered || monotonic_ms() - peer->started_at >= GATHER_LIMIT_MS) {
        int size = rtcGetLocalDescription(peer->pc, out, CLOUDSSH_PEER_SDP_LIMIT + 1);
        result = size > 1 ? size - 1 : -1;
    }
    pthread_mutex_unlock(&peer->signal_lock);
    return result;
}

bool cloudssh_peer_set_answer(CloudSSHPeer *peer, const char *sdp, size_t count) {
    if (!peer || !sdp || count == 0 || count > CLOUDSSH_PEER_SDP_LIMIT || memchr(sdp, 0, count)) return false;
    char answer[CLOUDSSH_PEER_SDP_LIMIT + 1];
    memcpy(answer, sdp, count);
    answer[count] = 0;
    if (!strstr(answer, "\na=fingerprint:sha-256 ") || strstr(answer, " typ relay")) return false;
    pthread_mutex_lock(&peer->signal_lock);
    bool accepted = peer->started && !peer->answered && !is_stopped(peer) &&
                    rtcSetRemoteDescription(peer->pc, answer, "answer") == RTC_ERR_SUCCESS;
    if (accepted) peer->answered = true;
    pthread_mutex_unlock(&peer->signal_lock);
    return accepted;
}

static bool direct_candidate(const char *candidate) {
    const char *type = strstr(candidate, " typ ");
    if (!type) return false;
    type += 5;
    size_t length = strcspn(type, " \r\n");
    return (length == 4 && memcmp(type, "host", 4) == 0) ||
           (length == 5 && (memcmp(type, "srflx", 5) == 0 || memcmp(type, "prflx", 5) == 0));
}

bool cloudssh_peer_has_direct_path(CloudSSHPeer *peer) {
    if (!peer || is_stopped(peer) || !rtcIsOpen(peer->channel)) return false;
    char local[CANDIDATE_CAPACITY], remote[CANDIDATE_CAPACITY];
    return rtcGetSelectedCandidatePair(peer->pc, local, sizeof(local), remote, sizeof(remote)) > 0 &&
           direct_candidate(local) && direct_candidate(remote);
}

int32_t cloudssh_peer_send(CloudSSHPeer *peer, const uint8_t *data, size_t count, bool text) {
    if (!peer || !data || count == 0 || count > (text ? CLOUDSSH_PEER_TEXT_LIMIT : CLOUDSSH_PEER_FRAME_LIMIT) ||
        (text && memchr(data, 0, count))) return -1;
    pthread_mutex_lock(&peer->signal_lock);
    int result = 0;
    if (is_stopped(peer)) result = -1;
    else if (rtcIsOpen(peer->channel)) {
        int buffered = rtcGetBufferedAmount(peer->channel);
        if (buffered < 0 || !cloudssh_peer_has_direct_path(peer)) result = -1;
        else if ((size_t)buffered <= BYTE_LIMIT - count) {
            const char *bytes = (const char *)data;
            char string[CLOUDSSH_PEER_TEXT_LIMIT + 1];
            if (text) {
                memcpy(string, data, count);
                string[count] = 0;
                bytes = string;
            }
            result = rtcSendMessage(peer->channel, bytes, text ? -1 : (int)count) == RTC_ERR_SUCCESS ? (int)count : -1;
        }
    }
    pthread_mutex_unlock(&peer->signal_lock);
    return result;
}

int32_t cloudssh_peer_receive(CloudSSHPeer *peer, uint8_t *out, size_t capacity, bool *text, uint32_t wait_ms) {
    if (!peer || !out || capacity < CLOUDSSH_PEER_FRAME_LIMIT || !text) return -1;
    uint64_t deadline = monotonic_ms() + (wait_ms < RECEIVE_LIMIT_MS ? wait_ms : RECEIVE_LIMIT_MS);
    pthread_mutex_lock(&peer->lock);
    while (!peer->stopped && !peer->head) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) break;
        uint64_t remaining = deadline - now;
        struct timespec timeout = { (time_t)(remaining / 1000), (long)(remaining % 1000) * 1000000 };
        int status = pthread_cond_timedwait_relative_np(&peer->activity, &peer->lock, &timeout);
        if (status == ETIMEDOUT) break;
        if (status != 0) { peer->stopped = true; break; }
    }
    bool stopped = peer->stopped;
    bool available = peer->head != NULL;
    pthread_mutex_unlock(&peer->lock);
    if (stopped) return -1;
    if (!available) return 0;
    if (!cloudssh_peer_has_direct_path(peer)) { mark_stopped(peer); return -1; }

    pthread_mutex_lock(&peer->lock);
    Packet *packet = !peer->stopped ? peer->head : NULL;
    if (packet) {
        peer->head = packet->next;
        if (!peer->head) peer->tail = NULL;
        peer->queued_bytes -= packet->count;
        peer->queued_packets--;
    }
    pthread_mutex_unlock(&peer->lock);
    if (!packet) return -1;
    memcpy(out, packet->bytes, packet->count);
    *text = packet->text;
    int32_t count = (int32_t)packet->count;
    free(packet);
    return count;
}

void cloudssh_peer_stop(CloudSSHPeer *peer) {
    if (!peer) return;
    mark_stopped(peer);
    pthread_mutex_lock(&peer->signal_lock);
    if (!peer->transport_closed && peer->pc >= 0) {
        peer->transport_closed = true;
        rtcClosePeerConnection(peer->pc);
    }
    pthread_mutex_unlock(&peer->signal_lock);
}

void cloudssh_peer_destroy(CloudSSHPeer *peer) {
    if (!peer) return;
    cloudssh_peer_stop(peer);
    pthread_mutex_lock(&registry_lock);
    CloudSSHPeer **entry = &registry;
    while (*entry && *entry != peer) entry = &(*entry)->next;
    if (*entry) *entry = peer->next;
    pthread_mutex_unlock(&registry_lock);
    if (peer->channel >= 0) rtcDeleteDataChannel(peer->channel);
    if (peer->pc >= 0) rtcDeletePeerConnection(peer->pc);
    while (peer->head) {
        Packet *next = peer->head->next;
        free(peer->head);
        peer->head = next;
    }
    pthread_cond_destroy(&peer->activity);
    pthread_mutex_destroy(&peer->signal_lock);
    pthread_mutex_destroy(&peer->lock);
    free(peer);
}

int32_t cloudssh_peer_socket_pending(int32_t fd) {
    int pending = 0;
    return fd >= 0 && ioctl(fd, FIONREAD, &pending) == 0 && pending >= 0 ? (int32_t)pending : -1;
}
