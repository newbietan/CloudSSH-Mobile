#ifndef CLOUDSSH_OPENBSD_COMPAT_INCLUDES_H
#define CLOUDSSH_OPENBSD_COMPAT_INCLUDES_H

#define __STDC_WANT_LIB_EXT1__ 1
#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define HAVE_STDLIB_H 1
#define HAVE_BLF_H 1

// Keep the vendored internals separate from other libraries in the app binary.
#define bcrypt_pbkdf cloudssh_openbsd_bcrypt_pbkdf
#define Blowfish_encipher cloudssh_openbsd_blowfish_encipher
#define Blowfish_decipher cloudssh_openbsd_blowfish_decipher
#define Blowfish_initstate cloudssh_openbsd_blowfish_initstate
#define Blowfish_expand0state cloudssh_openbsd_blowfish_expand0state
#define Blowfish_expandstate cloudssh_openbsd_blowfish_expandstate
#define Blowfish_stream2word cloudssh_openbsd_blowfish_stream2word
#define blf_key cloudssh_openbsd_blf_key
#define blf_enc cloudssh_openbsd_blf_enc
#define blf_dec cloudssh_openbsd_blf_dec
#define blf_ecb_encrypt cloudssh_openbsd_blf_ecb_encrypt
#define blf_ecb_decrypt cloudssh_openbsd_blf_ecb_decrypt
#define blf_cbc_encrypt cloudssh_openbsd_blf_cbc_encrypt
#define blf_cbc_decrypt cloudssh_openbsd_blf_cbc_decrypt

static inline void cloudssh_clear_memory(void *buffer, size_t length) {
    (void)memset_s(buffer, length, 0, length);
}

static inline void cloudssh_free_safely(void *buffer, size_t length) {
    cloudssh_clear_memory(buffer, length);
    free(buffer);
}

#define explicit_bzero cloudssh_clear_memory
#define freezero cloudssh_free_safely

int bcrypt_pbkdf(const char *password, size_t password_length, const uint8_t *salt,
    size_t salt_length, uint8_t *key, size_t key_length, unsigned int rounds);

#endif
