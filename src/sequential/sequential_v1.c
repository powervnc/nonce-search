#define _POSIX_C_SOURCE 200809L
# include <time.h>
# include <stdio.h>
# include <stdint.h>
# include "sha1.h"
# include <string.h> // strlen, strcmp
#include <inttypes.h>

void print_bytes(const unsigned char data[], size_t length) {
    for(size_t i=0;i<length;i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

// I want the output to have a fixed length of 8 bytes
// ex: nonce = 7 --> output will be 00 00 00 07
void encode_nonce(uint64_t nonce, unsigned char output[8]){
     for(int i = 7; i>=0;i--) {
        output[i] = (unsigned char)(nonce & 0XFF);
        nonce = nonce >> 8;
     }
}

int matches_suffix(const unsigned char digest[], const char suffix[]) {
    char hex[41]; // used to convert the digest into  astring of 40 hexadeximals (+ '\0')
    // 1 char -> 2 hexadecimals
    for(int i=0; i<20;i++) {
        sprintf(hex + 2*i, "%02x", (unsigned int)digest[i]);
    }

    size_t suffix_length = strlen(suffix);
    if(suffix_length == 0 || suffix_length > 40) {
        return 0; 
    }

    return strcmp(hex+40-suffix_length,suffix) == 0; // check if the hexadecimal string has our suffix
}


int main() {
    unsigned char input[] = {'H', 'i'};
    size_t input_size = sizeof input;

    const char suffix[] = "abcdef";

    unsigned char nonce_bytes[8];
    encode_nonce(7, nonce_bytes);

    unsigned char message[sizeof input + 8]; // B | nonce

    unsigned char digest[SHA1_BLOCK_SIZE]; // alocates 20 bytes (40hexa decimals) for the result

   
    // printf("Message: ");
    // print_bytes(message, sizeof message);

    
    SHA1_CTX ctx; // stores sha-1 internal state

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (uint64_t nonce = 0;; nonce++) {
        encode_nonce(nonce, nonce_bytes);

        for(size_t i=0;i<input_size;i++){
            message[i] = input[i];
        }

        for(size_t i=input_size;i<input_size + 8; i++) {
            message[i] = nonce_bytes[i-input_size]; 
        }

        sha1_init(&ctx); // init. internal state (pass as &ctx in order to allow the alg. to modify it)
        sha1_update(&ctx, message, sizeof message); // gives our message to the sha-1 algorithm
        sha1_final(&ctx, digest); // adds padding, hashes and stores the res.

        if(matches_suffix(digest, suffix)) {
            clock_gettime(CLOCK_MONOTONIC, &end);
            double elapsed = (end.tv_sec - start.tv_sec)+ (end.tv_nsec - start.tv_nsec) / 1e9;
            uint64_t attempts = nonce + 1;

            printf("Matches suffix\n");
            printf("Found nonce: %" PRIu64 "\n", nonce);

            printf("Message: ");
            print_bytes(message, sizeof message);

            printf("SHA-1: ");
            print_bytes(digest, sizeof digest);

            double throughput = attempts / elapsed;

            printf("Execution time: %.6f seconds\n", elapsed);
            printf("Attempts: %" PRIu64 "\n", attempts);
            printf("Hashes per second: %.2f\n", throughput);
            break;
        }

        if (nonce == UINT64_MAX) {
            printf("No matching nonce found!\n");
            return 1;

        }
        
    }
    return 0;    
}