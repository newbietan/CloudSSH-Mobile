#ifndef CLOUDSSH_KEY_KDF_H
#define CLOUDSSH_KEY_KDF_H

#include <stddef.h>
#include <stdint.h>

// OpenSSH's AES-CTR profiles use a single bcrypt derivation of key followed by IV.
int cloudssh_openssh_derive_key(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t rounds,
    uint8_t *key_and_iv, size_t key_and_iv_length);

#endif
