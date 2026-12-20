#define _POSIX_C_SOURCE 200809L
# include <time.h>
# include <stdio.h>
# include <stdint.h>
# include "sha1.h"
# include <string.h> // strlen, memcmp
#include <inttypes.h>

// display results in hexadecimal
void print_bytes(const unsigned char data[], size_t length) {
    for(size_t i=0;i<length;i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

// I want nonce to have a fixed length of 8 bytes
// ex: nonce = 7 --> output will be 00 00 00 00 00 00 00 07
void encode_nonce(uint64_t nonce, unsigned char output[8]){
     for(int i = 7; i>=0;i--) {
        output[i] = (unsigned char)(nonce & 0XFF); //get the last 8 bits (nonce & ......11111111)  
        nonce = nonce >> 8; // shift to right, get rid of the prev last 8 bits 
     }
}


// convert a hexadecimal character to its numerical value (0-15).
int hex_to_int(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}




int prepare_suffix(const char suffix[], unsigned char target[]) {
    /*
    Converts a lowercase hexadecimal suffix into bytes

    suffix: a string of 1-40 hexadecimal characters
    target: output buffer that conatins maximum 20 bytes

    Returns 1 on success, or 0 if the suffix is invalid.
    An odd-length suffix starts with a single digit in the first byte.

    // ex: suffix = "abcded" => target = {0xAB, 0xCD, 0xEF}
    // ex: suffix = "abcde" => target = {0xA, 0xBC, 0xDE}
    */
    
    size_t length = strlen(suffix);
    if (length == 0 || length > 40)
        return 0;

    size_t start = 0;
    if(length%2==1) {
        int first_hex = hex_to_int(suffix[0]);
        if(first_hex == -1)
            return 0;
        target[0] = first_hex; 
        start += 1;
    }

    for (size_t i = start; i < length; i+=2) {
        int value1 = hex_to_int(suffix[i]);
        if (value1 == -1)
            return 0;

        int value2 = hex_to_int(suffix[i+1]);
        if (value2 == -1)
            return 0;

        target[start+i/2] = (value1 << 4) | value2; 
    }
    return 1;
}


int matches_suffix(const unsigned char digest[],const unsigned char target[], size_t length_string) {
    /*
    Function that compares the digest (the result of sha-1)  with the wanted suffix 
    digest: array fo 20 bytes (chars)
    target: suffix of maximum 20 bytes
    length_string: length of the original hexa string (between 1 and 40)
    Returns 1 on match, otherwise
    */
    if(length_string%2==1) {
      const char digest_byte = digest[20-((length_string+1)/2)];
    
      if ((digest_byte & 0x0F) != target[0]) return 0;
      return memcmp(digest+20-(length_string+1)/2+1, target+1, length_string/2) == 0;
    } 
    return memcmp(digest+20-length_string/2, target, length_string/2) == 0;
}



int main() {
    unsigned char input[] = {'H', 'i'};
    size_t input_size = sizeof input;

    const char suffix[] = "abcdef";  
    size_t suffix_length = strlen(suffix);
    if (suffix_length > 40) { // target = {0xAB, 0xCD, 0xEF}
        printf("The suffix is too long, must be maximum 20 bytes\n");
        return 1;
    }

    unsigned char target[20];
    if(prepare_suffix(suffix, target)==0) {
        fprintf(stderr, "Invalid hexidecimal suffix");
        return 1;
    }

    unsigned char nonce_bytes[8]; // i want to try values between [0, 2^64-1] for nonce
    unsigned char message[sizeof input + 8]; // input | nonce
    unsigned char digest[SHA1_BLOCK_SIZE]; // alocates 20 bytes (40 hexadecimals) for the result
    for(size_t i=0;i<input_size;i++){
            message[i] = input[i];
    }
         
    SHA1_CTX ctx; // stores sha-1 internal state

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (uint64_t nonce = 0;; nonce++) {
        encode_nonce(nonce, nonce_bytes);


        for(size_t i=input_size;i<input_size + 8; i++) {
            message[i] = nonce_bytes[i-input_size]; // input | nonce 
        }

        sha1_init(&ctx); // init. internal state (pass as &ctx in order to allow the alg. to modify it)
        sha1_update(&ctx, message, sizeof message); // gives our message to the sha-1 algorithm
        sha1_final(&ctx, digest); // adds padding, hashes and stores the res in digest.

        if(matches_suffix(digest, target, suffix_length)) {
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
