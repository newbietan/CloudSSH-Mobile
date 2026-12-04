#ifndef CLOUDSSH_OPENBSD_COMPAT_CRYPTO_API_H
#define CLOUDSSH_OPENBSD_COMPAT_CRYPTO_API_H

#include <CommonCrypto/CommonDigest.h>

#define crypto_hash_sha512_BYTES CC_SHA512_DIGEST_LENGTH

// All inputs are bounded by cloudssh_openssh_derive_key before reaching this adapter.
static inline void crypto_hash_sha512(unsigned char *digest, const void *bytes, size_t length) {
    (void)CC_SHA512(bytes, (CC_LONG)length, digest);
}

#endif
