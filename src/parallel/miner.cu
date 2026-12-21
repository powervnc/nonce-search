#include <cuda_runtime.h>
#include <time.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#define CUDA_CHECK(call) \
    do { \
        cudaError_t err = call; \
        if (err != cudaSuccess) { \
            fprintf(stderr, "CUDA error at %s:%d: %s\n", __FILE__, __LINE__, cudaGetErrorString(err)); \
            exit(1); \
        } \
    } while (0)

//sha1.h
#define SHA1_BLOCK_SIZE 20

typedef unsigned char BYTE;
typedef unsigned int  WORD;

typedef struct {
    BYTE data[64];
    WORD datalen;
    unsigned long long bitlen;
    WORD state[5];
    WORD k[4];
} SHA1_CTX;

//sha1.c
#define ROTLEFT(a, b) (((a) << (b)) | ((a) >> (32 - (b))))

__device__ void sha1_transform(SHA1_CTX *ctx, const BYTE data[])
{
    WORD a, b, c, d, e, i, j, t, m[80];

    for (i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = ((WORD)data[j] << 24) + (data[j + 1] << 16) + (data[j + 2] << 8) + (data[j + 3]);
    for ( ; i < 80; ++i) {
        m[i] = (m[i - 3] ^ m[i - 8] ^ m[i - 14] ^ m[i - 16]);
        m[i] = (m[i] << 1) | (m[i] >> 31);
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];

    for (i = 0; i < 20; ++i) {
        t = ROTLEFT(a, 5) + ((b & c) ^ (~b & d)) + e + ctx->k[0] + m[i];
        e = d;
        d = c;
        c = ROTLEFT(b, 30);
        b = a;
        a = t;
    }
    for ( ; i < 40; ++i) {
        t = ROTLEFT(a, 5) + (b ^ c ^ d) + e + ctx->k[1] + m[i];
        e = d;
        d = c;
        c = ROTLEFT(b, 30);
        b = a;
        a = t;
    }
    for ( ; i < 60; ++i) {
        t = ROTLEFT(a, 5) + ((b & c) ^ (b & d) ^ (c & d)) + e + ctx->k[2] + m[i];
        e = d;
        d = c;
        c = ROTLEFT(b, 30);
        b = a;
        a = t;
    }
    for ( ; i < 80; ++i) {
        t = ROTLEFT(a, 5) + (b ^ c ^ d) + e + ctx->k[3] + m[i];
        e = d;
        d = c;
        c = ROTLEFT(b, 30);
        b = a;
        a = t;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
}

__device__ void sha1_init(SHA1_CTX *ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xc3d2e1f0;
    ctx->k[0] = 0x5a827999;
    ctx->k[1] = 0x6ed9eba1;
    ctx->k[2] = 0x8f1bbcdc;
    ctx->k[3] = 0xca62c1d6;
}

__device__ void sha1_update(SHA1_CTX *ctx, const BYTE data[], size_t len)
{
    size_t i;

    for (i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha1_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

__device__ void sha1_final(SHA1_CTX *ctx, BYTE hash[])
{
    WORD i;

    i = ctx->datalen;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56)
            ctx->data[i++] = 0x00;
    }
    else {
        ctx->data[i++] = 0x80;
        while (i < 64)
            ctx->data[i++] = 0x00;
        sha1_transform(ctx, ctx->data);
        for (WORD j = 0; j < 56; ++j)
            ctx->data[j] = 0x00;
    }

    ctx->bitlen += ctx->datalen * 8;
    ctx->data[63] = ctx->bitlen;
    ctx->data[62] = ctx->bitlen >> 8;
    ctx->data[61] = ctx->bitlen >> 16;
    ctx->data[60] = ctx->bitlen >> 24;
    ctx->data[59] = ctx->bitlen >> 32;
    ctx->data[58] = ctx->bitlen >> 40;
    ctx->data[57] = ctx->bitlen >> 48;
    ctx->data[56] = ctx->bitlen >> 56;
    sha1_transform(ctx, ctx->data);

    for (i = 0; i < 4; ++i) {
        hash[i]      = (ctx->state[0] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 4]  = (ctx->state[1] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 8]  = (ctx->state[2] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 12] = (ctx->state[3] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 16] = (ctx->state[4] >> (24 - i * 8)) & 0x000000ff;
    }
}


void print_bytes(const unsigned char data[], size_t length) {
    for (size_t i = 0; i < length; i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

__device__ void encode_nonce(uint64_t nonce, unsigned char output[8]) {
    for (int i = 7; i >= 0; i--) {
        output[i] = (unsigned char)(nonce & 0xFF);
        nonce = nonce >> 8;
    }
}

int hex_to_int(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

int prepare_suffix(const char suffix[], unsigned char target[]) {
    size_t length = strlen(suffix);
    if (length == 0 || length > 40)
        return 0;

    size_t start = 0;
    if (length % 2 == 1) {
        int first_hex = hex_to_int(suffix[0]);
        if (first_hex == -1)
            return 0;
        target[0] = first_hex;
        start += 1;
    }

    for (size_t i = start; i < length; i += 2) {
        int value1 = hex_to_int(suffix[i]);
        if (value1 == -1)
            return 0;

        int value2 = hex_to_int(suffix[i + 1]);
        if (value2 == -1)
            return 0;

        target[start + i / 2] = (value1 << 4) | value2;
    }
    return 1;
}

__device__ int matches_suffix(const unsigned char digest[], const unsigned char target[], size_t length_string) {
    if (length_string % 2 == 1) {
        const unsigned char digest_byte = digest[20 - ((length_string + 1) / 2)];
        if ((digest_byte & 0x0F) != target[0]) return 0;

        size_t offset = 20 - (length_string + 1) / 2 + 1;
        size_t count = length_string / 2;
        for (size_t i = 0; i < count; i++) {
            if (digest[offset + i] != target[1 + i]) return 0;
        }
        return 1;
    }

    size_t offset = 20 - length_string / 2;
    size_t count = length_string / 2;
    for (size_t i = 0; i < count; i++) {
        if (digest[offset + i] != target[i]) return 0;
    }
    return 1;
}


__global__ void worker_kernel(
    uint64_t start_nonce,
    uint64_t batch_size,
    const unsigned char *input,
    size_t input_size,
    const unsigned char *target,
    size_t suffix_length,
    int *finished,
    uint64_t *found_nonce,
    unsigned char *found_digest
) {
    uint64_t idx = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= batch_size) return;
    if (*finished != 0) return;

    uint64_t nonce = start_nonce + idx;

    unsigned char message[64];
    for (size_t i = 0; i < input_size; i++) {
        message[i] = input[i];
    }

    unsigned char nonce_bytes[8];
    encode_nonce(nonce, nonce_bytes);

    for (size_t i = input_size; i < input_size + 8; i++) {
        message[i] = nonce_bytes[i - input_size];
    }

    unsigned char digest[SHA1_BLOCK_SIZE];
    SHA1_CTX ctx;
    sha1_init(&ctx);
    sha1_update(&ctx, message, input_size + 8);
    sha1_final(&ctx, digest);

    if (matches_suffix(digest, target, suffix_length)) {
        if (atomicCAS(finished, 0, 1) == 0) {
            *found_nonce = nonce;
            for (int i = 0; i < SHA1_BLOCK_SIZE; i++) {
                found_digest[i] = digest[i];
            }
        }
    }
}


int main() {
    const char suffix[] = "abcdef012";
    static const unsigned char input[] = {'H', 'i'};
    size_t input_size = sizeof(input);
    size_t suffix_length = strlen(suffix);
    unsigned char target[20];

    if (suffix_length > 40) {
        printf("The suffix is too long, must be maximum 20 bytes\n");
        return 1;
    }

    if (prepare_suffix(suffix, target) == 0) {
        fprintf(stderr, "Invalid hexadecimal suffix\n");
        return 1;
    }
    unsigned char *d_input, *d_target, *d_found_digest;
    int *d_finished;
    uint64_t *d_found_nonce;

    CUDA_CHECK(cudaMalloc(&d_input, input_size));
    CUDA_CHECK(cudaMalloc(&d_target, 20));
    CUDA_CHECK(cudaMalloc(&d_finished, sizeof(int)));
    CUDA_CHECK(cudaMalloc(&d_found_nonce, sizeof(uint64_t)));
    CUDA_CHECK(cudaMalloc(&d_found_digest, SHA1_BLOCK_SIZE));

    CUDA_CHECK(cudaMemcpy(d_input, input, input_size, cudaMemcpyHostToDevice));
    CUDA_CHECK(cudaMemcpy(d_target, target, 20, cudaMemcpyHostToDevice));
    CUDA_CHECK(cudaMemset(d_finished, 0, sizeof(int)));

    // Launch parameters: 256 threads per block, ~16.7 million nonces per batch
    const int threads_per_block = 256;
    const uint64_t batch_size = 1ULL << 24;
    const int blocks = (batch_size + threads_per_block - 1) / threads_per_block;

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    int h_finished = 0;
    uint64_t current_nonce = 0;

    while (!h_finished) {
        worker_kernel<<<blocks, threads_per_block>>>(
            current_nonce, batch_size, d_input, input_size,
            d_target, suffix_length, d_finished, d_found_nonce, d_found_digest
        );
        CUDA_CHECK(cudaGetLastError());
        CUDA_CHECK(cudaDeviceSynchronize());

        CUDA_CHECK(cudaMemcpy(&h_finished, d_finished, sizeof(int), cudaMemcpyDeviceToHost));
        if (h_finished) break;

        if (UINT64_MAX - current_nonce < batch_size) break;
        current_nonce += batch_size;
    }

    clock_gettime(CLOCK_MONOTONIC, &end);

    if (h_finished) {
        uint64_t winning_nonce;
        unsigned char winning_digest[SHA1_BLOCK_SIZE];
        CUDA_CHECK(cudaMemcpy(&winning_nonce, d_found_nonce, sizeof(uint64_t), cudaMemcpyDeviceToHost));
        CUDA_CHECK(cudaMemcpy(winning_digest, d_found_digest, SHA1_BLOCK_SIZE, cudaMemcpyDeviceToHost));

        printf("Found nonce: %" PRIu64 "\n", winning_nonce);
        printf("SHA-1: ");
        print_bytes(winning_digest, SHA1_BLOCK_SIZE);

        double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
        printf("Execution time: %.6f seconds\n", elapsed);
    } else {
        printf("No matching nonce found!\n");
        return 1;
    }

    cudaFree(d_input);
    cudaFree(d_target);
    cudaFree(d_finished);
    cudaFree(d_found_nonce);
    cudaFree(d_found_digest);

    return 0;
}
