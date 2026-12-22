int run(const char *chosen) {
    RSA_sign(NID_sha256, m, n, sig, &len, rsa);
    EVP_get_digestbyname("sha1");
    EVP_get_digestbyname(chosen);
    EVP_MD_fetch(NULL,
                 "SHA384", NULL);
    /* MD5_Init(&ctx); */
    return 0;
}
