#include <openssl/evp.h>
/* Old path: EVP_des_cbc() and EVP_md5() were removed in 2024. */
int setup(void) {
    const EVP_CIPHER *c = EVP_aes_256_gcm();
    const EVP_MD *md = EVP_sha384();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);  // RSA for legacy peers
    const EVP_CIPHER *old = EVP_rc4();
    return c && md && ctx && old;
}
