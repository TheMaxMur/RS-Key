// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

#include <fido.h>
#include <fido/es256.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __APPLE__
#include <string.h>
#else
#include <sys/random.h>
#endif

static void check(int rc)
{
    if (rc != FIDO_OK) {
        fprintf(stderr, "%s\n", fido_strerr(rc));
        exit(1);
    }
}

static void random_hash(unsigned char hash[32])
{
#ifdef __APPLE__
    arc4random_buf(hash, 32);
#else
    if (getrandom(hash, 32, 0) != 32)
        exit(1);
#endif
}

int main(void)
{
    const char *path = getenv("CFBK_TEST_HID");
    const char *rp = "lab.example";
    unsigned char hash[32];
    const unsigned char user[] = {1};

    if (!path) {
        fputs("No virtual HID\n", stderr);
        return 2;
    }
#ifdef __APPLE__
    char registry[sizeof("ioreg://") + 20];
    if (!*path || strspn(path, "0123456789") != strlen(path) || strlen(path) > 20)
        return 2;
    snprintf(registry, sizeof registry, "ioreg://%s", path);
    path = registry;
#endif
    fido_init(0);
    fido_dev_t *dev = fido_dev_new();
    fido_cred_t *cred = fido_cred_new();
    fido_assert_t *assertion = fido_assert_new();
    es256_pk_t *pk = es256_pk_new();
    if (!dev || !cred || !assertion || !pk)
        return 1;
    check(fido_dev_open(dev, path));
    random_hash(hash);
    check(fido_cred_set_type(cred, COSE_ES256));
    check(fido_cred_set_clientdata_hash(cred, hash, sizeof hash));
    check(fido_cred_set_rp(cred, rp, "Lab"));
    check(fido_cred_set_user(cred, user, sizeof user, "tester", "Tester", NULL));
    check(fido_dev_make_cred(dev, cred, NULL));
    check(es256_pk_from_ptr(pk, fido_cred_pubkey_ptr(cred), fido_cred_pubkey_len(cred)));

    random_hash(hash);
    check(fido_assert_set_clientdata_hash(assertion, hash, sizeof hash));
    check(fido_assert_set_rp(assertion, rp));
    check(fido_assert_allow_cred(assertion, fido_cred_id_ptr(cred), fido_cred_id_len(cred)));
    check(fido_dev_get_assert(dev, assertion, NULL));
    check(fido_assert_verify(assertion, 0, COSE_ES256, pk));
    puts("Verified assertion");
    es256_pk_free(&pk);
    fido_assert_free(&assertion);
    fido_cred_free(&cred);
    check(fido_dev_close(dev));
    fido_dev_free(&dev);
    return 0;
}
