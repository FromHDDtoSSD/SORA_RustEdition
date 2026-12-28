// Standalone fixture generator only. Fixed public test data, NEVER for wallets.
#include <cstdio>
#include <cstdlib>
#include "sign_fips204.h"

void randombytes(uint8_t *, size_t) { std::abort(); }

int main(int argc, char **) {
    uint8_t seed[32] = {}, pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    uint8_t message[32], sig[CRYPTO_BYTES], rnd[RNDBYTES] = {}, pre[2] = {};
    size_t n = 0;
    if (argc == 2 && std::fread(seed, 1, 32, stdin) != 32) return 5;
    if (crypto_sign_seed_keypair(pk, sk, seed)) return 1;
    if (std::fwrite(pk, 1, sizeof(pk), stdout) != sizeof(pk)) return 2;
    if (!std::fread(message, 1, 1, stdin)) return 0;
    if (std::fread(message + 1, 1, 31, stdin) != 31) return 3;
    if (crypto_sign_signature_internal(sig, &n, message, 32, pre, 2, rnd, sk) ||
        n != sizeof(sig) || crypto_sign_verify(sig, n, message, 32, pre, 0, pk))
        return 4;
    return std::fwrite(sig, 1, n, stdout) != n;
}
