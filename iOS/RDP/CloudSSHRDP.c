#include "CloudSSHRDP.h"

#include <freerdp/addin.h>
#include <freerdp/autodetect.h>
#include <freerdp/channels/channels.h>
#include <freerdp/client/channels.h>
#include <freerdp/client/disp.h>
#include <freerdp/codec/color.h>
#include <freerdp/event.h>
#include <freerdp/freerdp.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/input.h>
#include <freerdp/settings.h>
#include <freerdp/transport_io.h>
#include <freerdp/update.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <winpr/synch.h>
#include <winpr/sysinfo.h>
#include <winpr/wlog.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    INPUT_CAPACITY = 256, SCANCODE_LIMIT = 0x200, MAX_AXIS = 1920, MAX_PIXELS = 1920 * 1200,
    RESIZE_DEBOUNCE_MS = 300, RESIZE_INTERVAL_MS = 700,
    MAX_WINDOWS_RTT_MS = 60000, WINDOWS_RTT_FRESH_MS = 30000,
    MAX_PEM_LENGTH = 128 * 1024, RDP_PROTOCOL_HYBRID = 2, MAX_PROBE_TIMEOUT = 12000
};

typedef enum { MOUSE, KEY, TEXT } InputKind;
typedef struct { InputKind kind; uint16_t flags, first, second; } Input;
typedef struct { uint32_t width, height; uint64_t changed_at; } Viewport;

struct CloudSSHRDP {
    freerdp *instance;
    char *host;
    char *username;
    char *domain;
    char *password;
    uint16_t port;
    int stream_fd;
    bool uses_stream;
    bool observe_only;
    uint8_t leaf_sha256[32];
    atomic_bool started;
    atomic_bool cancelled;
    atomic_bool ready;
    bool accepted_certificate;
    bool certificate_rejected;
    bool observed_certificate;
    bool dirty;
    HANDLE wake;
    pthread_mutex_t input_lock;
    Input input[INPUT_CAPACITY];
    size_t input_count;
    size_t pending_releases;
    bool held_keys[SCANCODE_LIMIT];
    bool held_mouse[2];
    Viewport viewport;
    bool viewport_pending;
    uint64_t last_layout_at;
    uint64_t started_at;
    uint64_t windows_rtt_at;
    _Atomic(DispClientContext *) display_control;
    atomic_uint display_control_area;
    CloudSSHRDPStatistics statistics;
};

typedef struct {
    rdpContext base;
    CloudSSHRDP *session;
} CloudSSHRDPContext;

static CloudSSHRDP *session_for(rdpContext *context) {
    return ((CloudSSHRDPContext *)context)->session;
}

bool cloudssh_rdp_leaf_sha256(const uint8_t *pem_chain, size_t length, uint8_t digest[32]) {
    if (!pem_chain || !digest || length == 0 || length > MAX_PEM_LENGTH) return false;
    BIO *reader = BIO_new_mem_buf(pem_chain, (int)length);
    if (!reader) return false;
    // FreeRDP supplies the full PEM chain with the actual leaf as its first certificate.
    X509 *leaf = PEM_read_bio_X509(reader, NULL, NULL, NULL);
    unsigned int size = 0;
    bool valid = leaf && X509_digest(leaf, EVP_sha256(), digest, &size) == 1 && size == 32;
    X509_free(leaf);
    BIO_free(reader);
    return valid;
}

static void erase_string(char **string) {
    if (*string) {
        OPENSSL_cleanse(*string, strlen(*string));
        free(*string);
        *string = NULL;
    }
}

static void erase_staged_login(CloudSSHRDP *session) {
    erase_string(&session->password);
    erase_string(&session->username);
    erase_string(&session->domain);
}

static bool read_peer_digest(freerdp *instance, const BYTE *pem, size_t length, const char *host,
                             UINT16 port, DWORD flags, uint8_t observed[32]) {
    CloudSSHRDP *session = session_for(instance->context);
    return freerdp_settings_get_uint32(instance->context->settings, FreeRDP_SelectedProtocol) == RDP_PROTOCOL_HYBRID &&
           !atomic_load(&session->cancelled) &&
           !(flags & (VERIFY_CERT_FLAG_REDIRECT | VERIFY_CERT_FLAG_GATEWAY | VERIFY_CERT_FLAG_HTTP)) &&
           host && strcasecmp(session->host, host) == 0 && port == session->port &&
           cloudssh_rdp_leaf_sha256(pem, length, observed);
}

static int observe_certificate(freerdp *instance, const BYTE *pem, size_t length,
                               const char *host, UINT16 port, DWORD flags) {
    CloudSSHRDP *session = session_for(instance->context);
    if (!session->observed_certificate && read_peer_digest(instance, pem, length, host, port, flags, session->leaf_sha256)) {
        session->observed_certificate = true;
    }
    // Returning rejection here ends TLS before transport_connect_nla can start CredSSP.
    return 0;
}

static int verify_certificate(freerdp *instance, const BYTE *pem, size_t length,
                              const char *host, UINT16 port, DWORD flags) {
    CloudSSHRDP *session = session_for(instance->context);
    rdpSettings *settings = instance->context->settings;
    if (freerdp_settings_get_uint32(settings, FreeRDP_SelectedProtocol) != RDP_PROTOCOL_HYBRID) return 0;
    uint8_t observed[32];
    if (session->accepted_certificate || !read_peer_digest(instance, pem, length, host, port, flags, observed) ||
        CRYPTO_memcmp(observed, session->leaf_sha256, sizeof(observed)) != 0) {
        session->certificate_rejected = true;
        erase_staged_login(session);
        return 0;
    }

    // transport_connect_nla starts CredSSP only after this TLS verification returns.
    // Authentication inputs stay out of FreeRDP settings (and the X.224 routing cookie) until here.
    bool installed = freerdp_settings_set_string(settings, FreeRDP_Username, session->username) &&
                     freerdp_settings_set_string(settings, FreeRDP_Domain, session->domain) &&
                     freerdp_settings_set_string(settings, FreeRDP_Password, session->password);
    erase_staged_login(session);
    session->accepted_certificate = installed;
    return installed ? 2 : 0;
}

static bool valid_size(uint32_t width, uint32_t height) {
    return width > 0 && width <= MAX_AXIS && height > 0 && height <= MAX_AXIS && width * height <= MAX_PIXELS;
}

static BOOL record_network_characteristics(rdpAutoDetect *autodetect, RDP_TRANSPORT_TYPE transport,
                                            UINT16 sequence, const rdpNetworkCharacteristicsResult *result) {
    (void)sequence;
    CloudSSHRDP *session = session_for(autodetect->context);
    if (!session->accepted_certificate || transport != RDP_TRANSPORT_TCP ||
        !result || result->type == RDP_NETCHAR_RESERVED || result->averageRTT > MAX_WINDOWS_RTT_MS) return TRUE;
    pthread_mutex_lock(&session->input_lock);
    session->statistics.windows_rtt_ms = result->averageRTT;
    session->statistics.has_windows_rtt = true;
    session->windows_rtt_at = GetTickCount64();
    pthread_mutex_unlock(&session->input_lock);
    return TRUE;
}

static UINT display_caps(DispClientContext *display, UINT32 monitors, UINT32 factor_a, UINT32 factor_b) {
    CloudSSHRDP *session = display->custom;
    if (atomic_load(&session->display_control) == display) {
        uint64_t area = (uint64_t)factor_a * factor_b;
        if (monitors == 0 || area == 0) area = 0;
        else if (area > MAX_PIXELS || monitors > MAX_PIXELS / area) area = MAX_PIXELS;
        else area *= monitors;
        atomic_store(&session->display_control_area, (uint32_t)area);
        SetEvent(session->wake);
    }
    return CHANNEL_RC_OK;
}

static void channel_connected(void *context, const ChannelConnectedEventArgs *event) {
    if (strcmp(event->name, DISP_DVC_CHANNEL_NAME) != 0 || !event->pInterface) return;
    CloudSSHRDP *session = session_for(context);
    DispClientContext *display = event->pInterface;
    display->custom = session;
    display->DisplayControlCaps = display_caps;
    atomic_store(&session->display_control, display);
}

static void channel_disconnected(void *context, const ChannelDisconnectedEventArgs *event) {
    if (strcmp(event->name, DISP_DVC_CHANNEL_NAME) != 0) return;
    CloudSSHRDP *session = session_for(context);
    atomic_store(&session->display_control, NULL);
    atomic_store(&session->display_control_area, 0);
}

static int addin_status;
static pthread_once_t register_addins_once = PTHREAD_ONCE_INIT;

static void register_addins(void) {
    addin_status = freerdp_register_addin_provider(freerdp_channels_load_static_addin_entry, 0);
}

static BOOL pre_connect(freerdp *instance) {
    rdpContext *context = instance->context;
    if (pthread_once(&register_addins_once, register_addins) != 0 || addin_status != 0 ||
        PubSub_SubscribeChannelConnected(context->pubSub, channel_connected) != 0 ||
        PubSub_SubscribeChannelDisconnected(context->pubSub, channel_disconnected) != 0) return FALSE;
    const char *arguments[] = { DISP_CHANNEL_NAME };
    ADDIN_ARGV *display = freerdp_addin_argv_new(1, arguments);
    if (!display) return FALSE;
    if (!freerdp_dynamic_channel_collection_add(context->settings, display)) {
        freerdp_addin_argv_free(display);
        return FALSE;
    }
    PVIRTUALCHANNELENTRY entry = freerdp_channels_load_static_addin_entry(
        "drdynvc", NULL, NULL, FREERDP_ADDIN_CHANNEL_STATIC | FREERDP_ADDIN_CHANNEL_ENTRYEX);
    return entry && freerdp_channels_client_load_ex(context->channels, context->settings,
        WINPR_FUNC_PTR_CAST(entry, PVIRTUALCHANNELENTRYEX), context->settings) == CHANNEL_RC_OK;
}

static void send_viewport(CloudSSHRDP *session, uint64_t now) {
    DispClientContext *display = atomic_load(&session->display_control);
    uint32_t area = atomic_load(&session->display_control_area);
    if (!display || area < DISPLAY_CONTROL_MIN_MONITOR_WIDTH * DISPLAY_CONTROL_MIN_MONITOR_HEIGHT ||
        now - session->last_layout_at < RESIZE_INTERVAL_MS ||
        !freerdp_is_active_state(session->instance->context)) return;

    pthread_mutex_lock(&session->input_lock);
    Viewport viewport = session->viewport;
    bool send = session->viewport_pending && now >= viewport.changed_at &&
                now - viewport.changed_at >= RESIZE_DEBOUNCE_MS;
    if (send) session->viewport_pending = false;
    pthread_mutex_unlock(&session->input_lock);
    if (!send) return;

    double scale = fmin(1, sqrt((double)area / ((double)viewport.width * viewport.height)));
    uint32_t width = (uint32_t)(viewport.width * scale) & ~1u;
    uint32_t height = (uint32_t)(viewport.height * scale);
    if (width < DISPLAY_CONTROL_MIN_MONITOR_WIDTH || height < DISPLAY_CONTROL_MIN_MONITOR_HEIGHT ||
        !valid_size(width, height) || width * height > area) return;
    const rdpGdi *gdi = session->instance->context->gdi;
    if (gdi && width == (uint32_t)gdi->width && height == (uint32_t)gdi->height) return;

    DISPLAY_CONTROL_MONITOR_LAYOUT layout = {
        .Flags = DISPLAY_CONTROL_MONITOR_PRIMARY,
        .Width = width, .Height = height,
        .PhysicalWidth = width * 254 / 960, .PhysicalHeight = height * 254 / 960,
        .Orientation = height > width ? 90 : 0,
        .DesktopScaleFactor = 100, .DeviceScaleFactor = 100,
    };
    session->last_layout_at = now;
    if (display->SendMonitorLayout(display, 1, &layout) == CHANNEL_RC_OK) {
        pthread_mutex_lock(&session->input_lock);
        session->statistics.layouts_sent++;
        pthread_mutex_unlock(&session->input_lock);
    }
}

static BOOL end_paint(rdpContext *context) {
    session_for(context)->dirty = true;
    return TRUE;
}

static BOOL desktop_resize(rdpContext *context) {
    uint32_t width = freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopWidth);
    uint32_t height = freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopHeight);
    if (!valid_size(width, height) || !gdi_resize(context->gdi, width, height)) return FALSE;
    session_for(context)->dirty = true;
    return TRUE;
}

static BOOL post_connect(freerdp *instance) {
    rdpContext *context = instance->context;
    if (!session_for(context)->accepted_certificate ||
        !valid_size(freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopWidth),
                    freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopHeight)) ||
        !gdi_init(instance, PIXEL_FORMAT_BGRA32)) return FALSE;
    context->update->EndPaint = end_paint;
    context->update->DesktopResize = desktop_resize;
    return TRUE;
}

static void post_disconnect(freerdp *instance) {
    if (instance->context->gdi) gdi_free(instance);
}

static BOOL refuse_redirect(freerdp *instance) {
    (void)instance;
    return FALSE;
}

static BOOL probe_pre_connect(freerdp *instance) {
    return !atomic_load(&session_for(instance->context)->cancelled);
}

static bool configure(CloudSSHRDP *session, const CloudSSHRDPConfiguration *config) {
    freerdp *instance = session->instance;
    instance->ContextSize = sizeof(CloudSSHRDPContext);
    instance->VerifyX509Certificate = session->observe_only ? observe_certificate : verify_certificate;
    instance->PreConnect = session->observe_only ? probe_pre_connect : pre_connect;
    instance->PostConnect = post_connect;
    instance->PostDisconnect = post_disconnect;
    instance->Redirect = refuse_redirect;
    if (!freerdp_context_new(instance)) return false;
    ((CloudSSHRDPContext *)instance->context)->session = session;
    if (!session->observe_only) {
        rdpAutoDetect *autodetect = autodetect_get(instance->context);
        if (autodetect) autodetect->NetworkCharacteristicsResult = record_network_characteristics;
    }
    rdpSettings *s = instance->context->settings;
    return freerdp_settings_set_string(s, FreeRDP_ServerHostname, config->host) &&
           freerdp_settings_set_uint32(s, FreeRDP_ServerPort, config->port) &&
           freerdp_settings_set_uint32(s, FreeRDP_DesktopWidth, config->width) &&
           freerdp_settings_set_uint32(s, FreeRDP_DesktopHeight, config->height) &&
           freerdp_settings_set_uint32(s, FreeRDP_ColorDepth, 32) &&
           freerdp_settings_set_uint32(s, FreeRDP_TcpConnectTimeout, 12000) &&
           freerdp_settings_set_uint32(s, FreeRDP_TcpAckTimeout, 30000) &&
           freerdp_settings_set_uint32(s, FreeRDP_CookieMaxLength, 0) &&
           freerdp_settings_set_bool(s, FreeRDP_MstscCookieMode, FALSE) &&
           freerdp_settings_set_uint16(s, FreeRDP_TLSMinVersion, TLS1_2_VERSION) &&
           freerdp_settings_set_bool(s, FreeRDP_ExternalCertificateManagement, TRUE) &&
           freerdp_settings_set_bool(s, FreeRDP_GatewayEnabled, FALSE) &&
           freerdp_settings_set_uint32(s, FreeRDP_ProxyType, PROXY_TYPE_IGNORE) &&
           freerdp_settings_set_bool(s, FreeRDP_SupportMultitransport, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_AutoReconnectionEnabled, FALSE) &&
           freerdp_settings_set_string(s, FreeRDP_CertificateAcceptedFingerprints, NULL) &&
           freerdp_settings_set_bool(s, FreeRDP_Authentication, TRUE) &&
           freerdp_settings_set_bool(s, FreeRDP_NegotiateSecurityLayer, TRUE) &&
           freerdp_settings_set_bool(s, FreeRDP_NlaSecurity, TRUE) &&
           freerdp_settings_set_bool(s, FreeRDP_TlsSecurity, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_RdpSecurity, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_ExtSecurity, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_RdstlsSecurity, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_AadSecurity, FALSE) &&
           freerdp_settings_set_bool(s, FreeRDP_NetworkAutoDetect, !session->observe_only) &&
           freerdp_settings_set_bool(s, FreeRDP_SupportDisplayControl, !session->observe_only) &&
           freerdp_settings_set_bool(s, FreeRDP_DynamicResolutionUpdate, !session->observe_only) &&
           freerdp_settings_set_bool(s, FreeRDP_SupportDynamicChannels, !session->observe_only) &&
           freerdp_settings_set_bool(s, FreeRDP_DesktopResize, !session->observe_only) &&
           freerdp_settings_set_bool(s, FreeRDP_SupportGraphicsPipeline, FALSE);
}

static bool valid_text(const char *text, size_t maximum) { return text && strnlen(text, maximum + 1) <= maximum; }

static CloudSSHRDP *create_session(const CloudSSHRDPConfiguration *config, bool observe_only) {
    CloudSSHRDP *session = calloc(1, sizeof(*session));
    if (!session) return NULL;
    session->stream_fd = -1;
    session->observe_only = observe_only;
    if (pthread_mutex_init(&session->input_lock, NULL) != 0) { free(session); return NULL; }
    atomic_init(&session->started, false);
    atomic_init(&session->cancelled, false);
    atomic_init(&session->ready, false);
    atomic_init(&session->display_control, NULL);
    atomic_init(&session->display_control_area, 0);
    session->host = strdup(config->host);
    if (!observe_only) {
        session->username = strdup(config->username);
        session->domain = strdup(config->domain);
        session->password = strdup(config->password);
        memcpy(session->leaf_sha256, config->leaf_sha256, sizeof(session->leaf_sha256));
    }
    session->port = config->port;
    session->wake = CreateEvent(NULL, FALSE, FALSE, NULL);
    session->instance = freerdp_new();
    if (!session->host || (!observe_only && (!session->username || !session->domain || !session->password)) || !session->wake ||
        !session->instance || !configure(session, config)) {
        cloudssh_rdp_destroy(session);
        return NULL;
    }
    return session;
}

CloudSSHRDP *cloudssh_rdp_create(const CloudSSHRDPConfiguration *config) {
    if (!config || !config->port || !config->leaf_sha256 || !valid_size(config->width, config->height) ||
        !valid_text(config->host, 253) || !*config->host || !valid_text(config->username, 256) || !*config->username ||
        !valid_text(config->domain, 256) || !valid_text(config->password, 4096)) return NULL;
    return create_session(config, false);
}

CloudSSHRDP *cloudssh_rdp_create_probe(const char *host, uint16_t port) {
    if (!port || !valid_text(host, 254) || !*host) return NULL;
    if (strchr(host, ':')) {
        struct in6_addr ipv6;
        if (inet_pton(AF_INET6, host, &ipv6) != 1) return NULL;
    } else if (host[strspn(host, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.")] != 0) {
        return NULL;
    }
    const CloudSSHRDPConfiguration config = { .host = host, .port = port, .width = 1280, .height = 800 };
    return create_session(&config, true);
}

static int consume_stream(rdpContext *context, rdpSettings *settings,
                          const char *host, int port, DWORD timeout) {
    (void)settings;
    (void)timeout;
    CloudSSHRDP *session = session_for(context);
    if (atomic_load(&session->cancelled) || !host || strcasecmp(session->host, host) != 0 ||
        port != session->port) return -1;
    int fd = session->stream_fd;
    session->stream_fd = -1;
    // The stock FreeRDP transport owns the returned descriptor and installs its TLS layer above it.
    return fd;
}

bool cloudssh_rdp_use_stream_fd(CloudSSHRDP *session, int fd) {
    if (!session || fd < 0 || session->uses_stream || atomic_load(&session->started)) return false;
    int type = 0;
    socklen_t type_size = sizeof(type);
    struct sockaddr_storage peer;
    socklen_t peer_size = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 || type != SOCK_STREAM ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_size) != 0) return false;
    int duplicate = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (duplicate < 0) return false;

    rdpContext *context = session->instance->context;
    const rdpTransportIo *defaults = freerdp_get_io_callbacks(context);
    if (!defaults) { close(duplicate); return false; }
    rdpTransportIo callbacks = *defaults;
    callbacks.TCPConnect = consume_stream;
    if (!freerdp_set_io_callbacks(context, &callbacks)) { close(duplicate); return false; }
    session->stream_fd = duplicate;
    session->uses_stream = true;
    return true;
}

static bool send_input(rdpInput *target, Input event) {
    switch (event.kind) {
        case MOUSE: return freerdp_input_send_mouse_event(target, event.flags, event.first, event.second);
        case KEY: return freerdp_input_send_keyboard_event_ex(target, event.flags != 0, FALSE, event.first);
        case TEXT: return freerdp_input_send_unicode_keyboard_event(target, 0, event.first) &&
                          freerdp_input_send_unicode_keyboard_event(target, KBD_FLAGS_RELEASE, event.first);
    }
    return false;
}

static bool drain_input(CloudSSHRDP *session) {
    Input pending[INPUT_CAPACITY];
    pthread_mutex_lock(&session->input_lock);
    size_t count = session->input_count;
    memcpy(pending, session->input, count * sizeof(*pending));
    session->input_count = 0;
    pthread_mutex_unlock(&session->input_lock);
    size_t sent = 0;
    while (sent < count && !atomic_load(&session->cancelled) &&
           send_input(session->instance->context->input, pending[sent])) sent++;
    pthread_mutex_lock(&session->input_lock);
    session->statistics.inputs_sent += sent;
    session->statistics.inputs_dropped += count - sent;
    pthread_mutex_unlock(&session->input_lock);
    return sent == count;
}

static void deliver_frame(CloudSSHRDP *session, void *context, CloudSSHRDPFrame frame) {
    rdpGdi *gdi = session->instance->context->gdi;
    if (gdi && gdi->width > 0 && gdi->height > 0 && valid_size((uint32_t)gdi->width, (uint32_t)gdi->height) &&
        gdi->primary_buffer && gdi->stride >= (uint32_t)gdi->width * 4 && gdi->stride <= MAX_AXIS * 4) {
        pthread_mutex_lock(&session->input_lock);
        if (session->statistics.frames == 0) session->statistics.first_frame_ms = GetTickCount64() - session->started_at;
        session->statistics.width = (uint32_t)gdi->width;
        session->statistics.height = (uint32_t)gdi->height;
        session->statistics.frames++;
        pthread_mutex_unlock(&session->input_lock);
        frame(context, gdi->primary_buffer, (uint32_t)gdi->width, (uint32_t)gdi->height, gdi->stride);
    }
    session->dirty = false;
}

CloudSSHRDPResult cloudssh_rdp_run(CloudSSHRDP *session, void *context, CloudSSHRDPFrame frame, uint32_t *error) {
    if (error) *error = 0;
    if (!session || session->observe_only || !frame || atomic_exchange(&session->started, true)) return CLOUDSSH_RDP_FAILED;
    if (atomic_load(&session->cancelled)) return CLOUDSSH_RDP_CANCELLED;
    freerdp *instance = session->instance;
    session->started_at = GetTickCount64();
    WLog_SetLogLevel(WLog_GetRoot(), WLOG_OFF);
    if (!freerdp_connect(instance)) {
        erase_staged_login(session);
        if (error) *error = freerdp_get_last_error(instance->context);
        if (atomic_load(&session->cancelled)) return CLOUDSSH_RDP_CANCELLED;
        return session->certificate_rejected ? CLOUDSSH_RDP_CERTIFICATE_REJECTED : CLOUDSSH_RDP_FAILED;
    }
    atomic_store(&session->ready, true);
    bool ok = true;
    ULONGLONG last_frame = 0;
    while (!atomic_load(&session->cancelled) && !freerdp_shall_disconnect_context(instance->context)) {
        HANDLE events[MAXIMUM_WAIT_OBJECTS] = { session->wake };
        DWORD count = freerdp_get_event_handles(instance->context, events + 1, MAXIMUM_WAIT_OBJECTS - 1);
        DWORD wait = WaitForMultipleObjects(count + 1, events, FALSE, session->dirty ? 32 : 250);
        if (atomic_load(&session->cancelled)) break;
        if (count == 0 || wait == WAIT_FAILED || (wait == WAIT_OBJECT_0 && !drain_input(session)) ||
            (wait > WAIT_OBJECT_0 && wait < WAIT_OBJECT_0 + count + 1 && !freerdp_check_event_handles(instance->context))) {
            ok = false;
            break;
        }
        ULONGLONG now = GetTickCount64();
        send_viewport(session, now);
        if (session->dirty && (last_frame == 0 || now - last_frame >= 32)) {
            deliver_frame(session, context, frame);
            last_frame = now;
        }
    }
    atomic_store(&session->ready, false);
    if (error) *error = freerdp_get_last_error(instance->context);
    const BOOL disconnect_ok = freerdp_disconnect(instance);
    if (atomic_load(&session->cancelled)) return CLOUDSSH_RDP_CANCELLED;
    if (session->certificate_rejected) return CLOUDSSH_RDP_CERTIFICATE_REJECTED;
    return ok && disconnect_ok ? CLOUDSSH_RDP_CLOSED : CLOUDSSH_RDP_FAILED;
}

typedef struct {
    CloudSSHRDP *session;
    uint32_t timeout_ms;
    bool expired;
} ProbeDeadline;

static void *stop_expired_probe(void *context) {
    ProbeDeadline *deadline = context;
    DWORD waited = WaitForSingleObject(deadline->session->wake, deadline->timeout_ms);
    if (waited != WAIT_OBJECT_0) {
        deadline->expired = true;
        cloudssh_rdp_stop(deadline->session);
    }
    return NULL;
}

CloudSSHRDPResult cloudssh_rdp_observe(CloudSSHRDP *session, uint32_t timeout_ms, uint8_t digest[32], uint32_t *error) {
    if (error) *error = 0;
    if (!session || !session->observe_only || !digest || timeout_ms == 0 || timeout_ms > MAX_PROBE_TIMEOUT ||
        atomic_exchange(&session->started, true)) return CLOUDSSH_RDP_FAILED;
    if (atomic_load(&session->cancelled)) return CLOUDSSH_RDP_CANCELLED;
    ProbeDeadline deadline = { .session = session, .timeout_ms = timeout_ms };
    pthread_t timer;
    if (pthread_create(&timer, NULL, stop_expired_probe, &deadline) != 0) return CLOUDSSH_RDP_FAILED;
    WLog_SetLogLevel(WLog_GetRoot(), WLOG_OFF);
    const BOOL connected = freerdp_connect(session->instance);
    SetEvent(session->wake);
    pthread_join(timer, NULL);
    if (connected) {
        const BOOL disconnected = freerdp_disconnect(session->instance);
        (void)disconnected;
        return CLOUDSSH_RDP_FAILED;
    }
    if (error) *error = freerdp_get_last_error(session->instance->context);
    if (deadline.expired) return CLOUDSSH_RDP_TIMED_OUT;
    if (atomic_load(&session->cancelled)) return CLOUDSSH_RDP_CANCELLED;
    if (!session->observed_certificate) return CLOUDSSH_RDP_FAILED;
    memcpy(digest, session->leaf_sha256, sizeof(session->leaf_sha256));
    return CLOUDSSH_RDP_CERTIFICATE_OBSERVED;
}

void cloudssh_rdp_stop(CloudSSHRDP *session) {
    if (session && !atomic_exchange(&session->cancelled, true)) {
        SetEvent(session->wake);
        const BOOL signalled = freerdp_abort_connect_context(session->instance->context);
        (void)signalled;
    }
}

static bool accepts_input(const CloudSSHRDP *session) {
    return session && atomic_load(&session->ready) && !atomic_load(&session->cancelled);
}

/* Protected by input_lock. Ordinary input cannot take space committed to a key/button release. */
static size_t available_input(const CloudSSHRDP *session) {
    return INPUT_CAPACITY - session->input_count - session->pending_releases;
}

static bool *held_input(CloudSSHRDP *session, Input event, bool *down) {
    if (event.kind == KEY) {
        *down = event.flags != 0;
        return &session->held_keys[event.first];
    }
    if (event.kind != MOUSE) return NULL;
    *down = (event.flags & CLOUDSSH_RDP_MOUSE_DOWN) != 0;
    switch (event.flags & ~CLOUDSSH_RDP_MOUSE_DOWN) {
        case CLOUDSSH_RDP_MOUSE_LEFT: return &session->held_mouse[0];
        case CLOUDSSH_RDP_MOUSE_RIGHT: return &session->held_mouse[1];
        default: return NULL;
    }
}

static bool queue(CloudSSHRDP *session, Input event) {
    if (!accepts_input(session)) return false;
    pthread_mutex_lock(&session->input_lock);
    size_t count = session->input_count;
    bool down = false;
    bool *held = held_input(session, event, &down);
    const bool changes_hold = held && *held != down;
    const size_t required = changes_hold ? (down ? 2 : 0) : 1;
    bool queued = true;
    if (event.kind == MOUSE && event.flags == CLOUDSSH_RDP_MOUSE_MOVE && count > 0 &&
        session->input[count - 1].kind == MOUSE && session->input[count - 1].flags == CLOUDSSH_RDP_MOUSE_MOVE) {
        session->input[count - 1] = event;
    } else if (required <= available_input(session)) {
        session->input[session->input_count++] = event;
        if (changes_hold) {
            *held = down;
            if (down) session->pending_releases++;
            else session->pending_releases--;
        }
    } else {
        queued = false;
        session->statistics.inputs_dropped++;
    }
    pthread_mutex_unlock(&session->input_lock);
    if (queued) SetEvent(session->wake);
    return queued;
}

bool cloudssh_rdp_mouse(CloudSSHRDP *session, uint16_t flags, uint16_t x, uint16_t y) {
    return queue(session, (Input){ .kind = MOUSE, .flags = flags, .first = x, .second = y });
}

bool cloudssh_rdp_key(CloudSSHRDP *session, uint16_t scancode, bool down) {
    if (scancode >= SCANCODE_LIMIT || !(scancode & 0xff)) return false;
    return queue(session, (Input){ .kind = KEY, .flags = down, .first = scancode });
}

bool cloudssh_rdp_key_chord(CloudSSHRDP *session, const uint16_t *scancodes, size_t count) {
    if (!accepts_input(session) || !scancodes || !count || count > INPUT_CAPACITY / 2) return false;
    uint16_t keys[INPUT_CAPACITY / 2];
    size_t needed = 0;
    pthread_mutex_lock(&session->input_lock);
    for (size_t i = 0; i < count; i++) {
        const uint16_t code = scancodes[i];
        if (code >= SCANCODE_LIMIT || !(code & 0xff)) {
            pthread_mutex_unlock(&session->input_lock);
            return false;
        }
        if (session->held_keys[code]) continue;
        bool already_collected = false;
        for (size_t j = 0; j < needed; j++) {
            if (keys[j] == code) { already_collected = true; break; }
        }
        if (!already_collected) keys[needed++] = code;
    }
    const bool queued = needed && needed * 2 <= available_input(session);
    if (queued) {
        for (size_t i = 0; i < needed; i++)
            session->input[session->input_count++] = (Input){ .kind = KEY, .flags = true, .first = keys[i] };
        for (size_t i = needed; i > 0; i--)
            session->input[session->input_count++] = (Input){ .kind = KEY, .first = keys[i - 1] };
    } else if (needed) {
        session->statistics.inputs_dropped += needed * 2;
    }
    pthread_mutex_unlock(&session->input_lock);
    if (queued) SetEvent(session->wake);
    return queued;
}

bool cloudssh_rdp_text(CloudSSHRDP *session, const uint16_t *units, size_t count) {
    if (!accepts_input(session) || !units || !count || count > INPUT_CAPACITY) return false;
    pthread_mutex_lock(&session->input_lock);
    bool queued = count <= available_input(session);
    if (queued) {
        for (size_t i = 0; i < count; i++) session->input[session->input_count++] = (Input){ .kind = TEXT, .first = units[i] };
    } else session->statistics.inputs_dropped += count;
    pthread_mutex_unlock(&session->input_lock);
    if (queued) SetEvent(session->wake);
    return queued;
}

void cloudssh_rdp_set_viewport(CloudSSHRDP *session, uint32_t width, uint32_t height) {
    if (!session || atomic_load(&session->cancelled)) return;
    width &= ~1u;
    bool valid = valid_size(width, height) &&
                 width >= DISPLAY_CONTROL_MIN_MONITOR_WIDTH && height >= DISPLAY_CONTROL_MIN_MONITOR_HEIGHT;
    pthread_mutex_lock(&session->input_lock);
    bool changed = valid && (session->viewport.width != width || session->viewport.height != height);
    if (changed) {
        session->viewport = (Viewport){ width, height, GetTickCount64() };
        session->viewport_pending = true;
    } else if (!valid) {
        session->viewport = (Viewport){ 0 };
        session->viewport_pending = false;
    }
    pthread_mutex_unlock(&session->input_lock);
    if (changed) SetEvent(session->wake);
}

bool cloudssh_rdp_statistics(CloudSSHRDP *session, CloudSSHRDPStatistics *statistics) {
    if (!session || !statistics) return false;
    pthread_mutex_lock(&session->input_lock);
    *statistics = session->statistics;
    if (statistics->has_windows_rtt && GetTickCount64() - session->windows_rtt_at >= WINDOWS_RTT_FRESH_MS) {
        statistics->has_windows_rtt = false;
        statistics->windows_rtt_ms = 0;
    }
    pthread_mutex_unlock(&session->input_lock);
    statistics->display_control_ready = atomic_load(&session->display_control_area) >=
        DISPLAY_CONTROL_MIN_MONITOR_WIDTH * DISPLAY_CONTROL_MIN_MONITOR_HEIGHT;
    return true;
}

void cloudssh_rdp_destroy(CloudSSHRDP *session) {
    if (!session) return;
    if (session->instance) {
        if (session->instance->context) freerdp_context_free(session->instance);
        freerdp_free(session->instance);
    }
    if (session->wake) CloseHandle(session->wake);
    if (session->stream_fd >= 0) close(session->stream_fd);
    pthread_mutex_destroy(&session->input_lock);
    erase_staged_login(session);
    OPENSSL_cleanse(session->input, sizeof(session->input));
    free(session->host);
    free(session);
}
