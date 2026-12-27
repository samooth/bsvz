/* C ABI smoke test: exercises the documented contract of include/bsvz.h.
 * Built and run by `zig build test` on native targets. */
#include "bsvz.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    char out[300];
    size_t out_len = 0;
    int rc;

    /* A short buffer must be reported, never overflowed. */
    rc = bsvz_mnemonic_generate(128, out, 8, &out_len);
    assert(rc == -3);

    /* Invalid entropy sizes are input errors. */
    rc = bsvz_mnemonic_generate(-1, out, sizeof(out), &out_len);
    assert(rc == -1);
    rc = bsvz_mnemonic_generate(999, out, sizeof(out), &out_len);
    assert(rc == -1);

    /* NULL output buffer. */
    rc = bsvz_mnemonic_generate(128, NULL, 0, &out_len);
    assert(rc == -1);

    rc = bsvz_mnemonic_generate(128, out, sizeof(out), &out_len);
    assert(rc == 0 && out_len > 0);

    /* Seed derivation: exactly 64 bytes. */
    unsigned char seed[64];
    rc = bsvz_mnemonic_to_seed(out, out_len, "", 0, seed, sizeof(seed));
    assert(rc == 0);
    rc = bsvz_mnemonic_to_seed(out, out_len, "", 0, seed, sizeof(seed) - 1);
    assert(rc == -3);

    /* HD key serialization and capacity handling. */
    char xprv[120];
    size_t xprv_len = 0;
    rc = bsvz_hd_from_seed(seed, sizeof(seed), xprv, sizeof(xprv), &xprv_len);
    assert(rc == 0 && xprv_len > 0);
    rc = bsvz_hd_from_seed(seed, sizeof(seed), xprv, 4, &xprv_len);
    assert(rc == -3);

    /* WIF roundtrip. */
    unsigned char priv[32] = {0};
    priv[31] = 1;
    char wif[80];
    size_t wif_len = 0;
    rc = bsvz_privkey_to_wif(priv, wif, sizeof(wif), &wif_len);
    assert(rc == 0 && wif_len > 0);

    unsigned char back[32];
    rc = bsvz_wif_to_privkey(wif, wif_len, back, sizeof(back));
    assert(rc == 0 && memcmp(priv, back, sizeof(priv)) == 0);
    rc = bsvz_wif_to_privkey(wif, wif_len, back, sizeof(back) - 1);
    assert(rc == -3);

    /* Private key -> public key -> address. */
    unsigned char pubkey[33];
    rc = bsvz_privkey_to_pubkey(priv, pubkey, sizeof(pubkey));
    assert(rc == 0);

    char addr[64];
    size_t addr_len = 0;
    rc = bsvz_pubkey_to_address(pubkey, sizeof(pubkey), addr, sizeof(addr), &addr_len);
    assert(rc == 0 && addr_len > 0);

    /* BRC-77 anyone sign/verify roundtrip. */
    unsigned char sig[300];
    size_t sig_len = 0;
    rc = bsvz_brc77_sign_anyone(priv, "hello", 5, sig, sizeof(sig), &sig_len);
    assert(rc == 0 && sig_len > 0);
    rc = bsvz_brc77_verify_anyone("hello", 5, sig, sig_len);
    assert(rc == 0);
    rc = bsvz_brc77_verify_anyone("hellx", 5, sig, sig_len);
    assert(rc != 0);

    /* Hashes: SHA-256("abc") and hash160(""). */
    const unsigned char abc[3] = {'a', 'b', 'c'};
    unsigned char sha[32];
    rc = bsvz_sha256(abc, sizeof(abc), sha, sizeof(sha));
    assert(rc == 0);
    const unsigned char sha_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    assert(memcmp(sha, sha_abc, 32) == 0);

    unsigned char h160[20];
    rc = bsvz_hash160(NULL, 0, h160, sizeof(h160));
    assert(rc == 0);
    const unsigned char h160_empty[20] = {
        0xb4, 0x72, 0xa2, 0x66, 0xd0, 0xbd, 0x89, 0xc1,
        0x37, 0x06, 0xa4, 0x13, 0x2c, 0xcf, 0xb1, 0x6f,
        0x7c, 0x3b, 0x9f, 0xcb,
    };
    assert(memcmp(h160, h160_empty, 20) == 0);

    unsigned char h256[32];
    rc = bsvz_hash256(NULL, 0, h256, sizeof(h256));
    assert(rc == 0);
    rc = bsvz_hash256(NULL, 0, h256, 31);
    assert(rc == -3);

    /* Address decode roundtrip + P2PKH lock script. */
    unsigned char decoded_hash[20];
    unsigned char network = 255;
    rc = bsvz_address_decode_p2pkh(addr, addr_len, decoded_hash, sizeof(decoded_hash), &network);
    assert(rc == 0 && network == 0);
    rc = bsvz_address_decode_p2pkh(addr, addr_len, decoded_hash, 19, &network);
    assert(rc == -3);

    unsigned char lock_script[25];
    size_t lock_len = 0;
    rc = bsvz_script_p2pkh_lock(decoded_hash, lock_script, sizeof(lock_script), &lock_len);
    assert(rc == 0 && lock_len == 25);
    assert(lock_script[0] == 0x76 && lock_script[1] == 0xa9 && lock_script[2] == 0x14);

    /* ECDSA DER sign/verify over a digest. */
    unsigned char der_sig[80];
    size_t der_len = 0;
    rc = bsvz_ecdsa_sign_der(priv, sha, der_sig, sizeof(der_sig), &der_len);
    assert(rc == 0 && der_len > 0);
    rc = bsvz_ecdsa_verify_der(pubkey, sizeof(pubkey), sha, der_sig, der_len);
    assert(rc == 0);
    /* wrong digest fails */
    unsigned char bad_digest[32];
    memcpy(bad_digest, sha, 32);
    bad_digest[0] ^= 0xff;
    rc = bsvz_ecdsa_verify_der(pubkey, sizeof(pubkey), bad_digest, der_sig, der_len);
    assert(rc != 0);

    printf("C ABI smoke test passed\n");
    return 0;
}
