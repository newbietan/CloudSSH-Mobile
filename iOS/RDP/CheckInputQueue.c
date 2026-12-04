#include "CloudSSHRDP.c"

#include <stdio.h>

#define REQUIRE(condition) do { \
    if (!(condition)) { fprintf(stderr, "RDP input check failed at line %d\n", __LINE__); return 1; } \
} while (0)

int main(void) {
    CloudSSHRDP session = {0};
    atomic_init(&session.ready, true);
    atomic_init(&session.cancelled, false);
    REQUIRE(pthread_mutex_init(&session.input_lock, NULL) == 0);
    session.wake = CreateEvent(NULL, TRUE, FALSE, NULL);
    REQUIRE(session.wake != NULL);

    uint16_t text[INPUT_CAPACITY] = { 'x' };
    const uint16_t control = 0x1d;
    const uint16_t end = 0x14f;
    REQUIRE(cloudssh_rdp_key(&session, control, true));
    REQUIRE(cloudssh_rdp_mouse(&session, CLOUDSSH_RDP_MOUSE_LEFT | CLOUDSSH_RDP_MOUSE_DOWN, 10, 20));
    REQUIRE(cloudssh_rdp_text(&session, text, INPUT_CAPACITY - 4));
    REQUIRE(!cloudssh_rdp_key_chord(&session, &end, 1));
    REQUIRE(session.input_count == INPUT_CAPACITY - 2 && session.pending_releases == 2);
    REQUIRE(cloudssh_rdp_key(&session, control, false));
    REQUIRE(cloudssh_rdp_mouse(&session, CLOUDSSH_RDP_MOUSE_LEFT, 10, 20));
    REQUIRE(session.input_count == INPUT_CAPACITY && session.pending_releases == 0);
    REQUIRE(session.input[INPUT_CAPACITY - 2].kind == KEY && !session.input[INPUT_CAPACITY - 2].flags);
    REQUIRE(session.input[INPUT_CAPACITY - 1].flags == CLOUDSSH_RDP_MOUSE_LEFT);

    session.input_count = 0;
    REQUIRE(cloudssh_rdp_key(&session, control, true));
    const uint16_t chord[] = { control, 0x38, end, end };
    REQUIRE(cloudssh_rdp_key_chord(&session, chord, sizeof(chord) / sizeof(*chord)));
    REQUIRE(session.input_count == 5 && session.pending_releases == 1);
    REQUIRE(session.input[1].first == 0x38 && session.input[1].flags);
    REQUIRE(session.input[2].first == end && session.input[2].flags);
    REQUIRE(session.input[3].first == end && !session.input[3].flags);
    REQUIRE(session.input[4].first == 0x38 && !session.input[4].flags);
    REQUIRE(cloudssh_rdp_key(&session, control, false));
    REQUIRE(session.pending_releases == 0 && session.input[5].first == control && !session.input[5].flags);
    REQUIRE(!cloudssh_rdp_key(&session, 0x200, true));
    REQUIRE(!cloudssh_rdp_key_chord(&session, (uint16_t[]){ 0x100 }, 1));
    REQUIRE(session.input_count == 6);

    CloseHandle(session.wake);
    pthread_mutex_destroy(&session.input_lock);
    puts("RDP key and mouse releases survive a full queue. Shortcuts enqueue as an ordered batch.");
    return 0;
}
