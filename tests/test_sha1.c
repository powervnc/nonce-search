#include <stdio.h>
#include <string.h>
#include "sha1.h"
#include <assert.h>

int main(void) {
    unsigned char input[] = "";
    unsigned char digest[SHA1_BLOCK_SIZE];
    const unsigned char expected[] = {
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d,
    0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09 };

    SHA1_CTX ctx;

    sha1_init(&ctx);
    sha1_update(&ctx, input, strlen((char *)input));
    sha1_final(&ctx, digest);

    // for (size_t i = 0; i < sizeof digest; i++) {
    //     printf("%02x", (unsigned int)digest[i]);
    // }

    assert(sizeof digest == sizeof expected);
    assert(memcmp(digest, expected, sizeof digest) == 0);

    printf("All tests passed. Sha-1 works!\n");

    return 0;
}