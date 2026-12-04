#include "CloudSSHKeyKDF.h"
#include "includes.h"

int cloudssh_openssh_derive_key(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t rounds,
    uint8_t *key_and_iv, size_t key_and_iv_length) {
    if (password == NULL || salt == NULL || key_and_iv == NULL ||
        password_length == 0 || password_length > 1024 ||
        salt_length < 8 || salt_length > 64 || rounds < 1 || rounds > 64 ||
        (key_and_iv_length != 32 && key_and_iv_length != 40 && key_and_iv_length != 48)) {
        return -1;
    }
    return bcrypt_pbkdf((const char *)password, password_length, salt, salt_length,
        key_and_iv, key_and_iv_length, rounds);
}
