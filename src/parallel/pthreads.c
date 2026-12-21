#define _POSIX_C_SOURCE 200809L
#define NUMBER_THREADS 20
# include <time.h>
# include <stdio.h>
# include <stdint.h>
# include "sha1.h"
# include <string.h> // strlen, memcmp
# include <inttypes.h>
# include <stdatomic.h>
# include <stdbool.h>
# include <pthread.h>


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

uint64_t attempts = 0;
size_t suffix_length;
unsigned char target[20];
atomic_bool finished = false;
struct timespec start, end;
static const unsigned char input[] = {'H', 'i'};
size_t input_size = sizeof input;

typedef struct pthreads
{
    uint64_t start_i;
    uint64_t end_i;
} Args;
 

void *worker(void *args) {
    Args ar = *(Args*)args;
    uint64_t start_i = ar.start_i;
    uint64_t end_i=ar.end_i;
    unsigned char message[input_size + 8]; // input | nonce
    memcpy(message, input, input_size);
    for(uint64_t nonce=start_i; nonce<=end_i;nonce++) {
        if(atomic_load_explicit(&finished, memory_order_relaxed)) {
            return NULL;
        }
        unsigned char nonce_bytes[8];
        encode_nonce(nonce, nonce_bytes);

        for(size_t i=input_size;i<input_size + 8; i++) {
            message[i] = nonce_bytes[i-input_size];
        }
        
        unsigned char digest[SHA1_BLOCK_SIZE]; // alocates 20 bytes (40 hexadecimals) for the result
        SHA1_CTX ctx; // stores sha-1 internal state
        sha1_init(&ctx); // init. internal state (pass as &ctx in order to allow the alg. to modify it)
        sha1_update(&ctx, message, sizeof message); // gives our message to the sha-1 algorithm
        sha1_final(&ctx, digest); // adds padding, hashes and stores the res in digest.

        if(matches_suffix(digest, target, suffix_length) ) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if(!atomic_exchange_explicit(&finished, true, memory_order_acq_rel)) {
                end = now;
                printf("Found nonce: %" PRIu64 "\n", nonce);
                printf("SHA-1: ");
                print_bytes(digest, sizeof digest);
            }
            return NULL;
        }
        if (nonce == end_i)
        break;
    }
    return NULL;
}

int main() {
    const char suffix[] = "abcdef";  
    suffix_length = strlen(suffix);
    if (suffix_length > 40) { // target = {0xAB, 0xCD, 0xEF}
        printf("The suffix is too long, must be maximum 20 bytes\n");
        return 1;
    }

    if(prepare_suffix(suffix, target)==0) {
        fprintf(stderr, "Invalid hexidecimal suffix");
        return 1;
    }


    pthread_t threads[NUMBER_THREADS];
    Args args[NUMBER_THREADS];
    size_t created = 0;
    int failed = 0;
    const uint64_t div = UINT64_MAX / NUMBER_THREADS;
      
    clock_gettime(CLOCK_MONOTONIC, &start);
    for(uint64_t i=0; i<NUMBER_THREADS; i++)
    {
        args[i] = (Args){
            i*div,
            i == NUMBER_THREADS - 1 ? UINT64_MAX : (i + 1) * div - 1
        };
    }
    for(uint64_t i=0; i< NUMBER_THREADS; i++) {
        int error = pthread_create(&threads[i], NULL, worker, &args[i]);
        if (error != 0) {
            fprintf(stderr, "pthread_create failed: %s\n", strerror(error));
            atomic_store_explicit(&finished, true, memory_order_relaxed);
            failed = 1;
            break;
        }
        created++;
    }

    for(size_t i=0; i<created;i++) {
        int error = pthread_join(threads[i], NULL);
        if (error != 0) {
            fprintf(stderr, "pthread_join failed: %s\n", strerror(error));
            atomic_store_explicit(&finished, true, memory_order_relaxed);
            failed = 1;
        }
    }

    if (failed)
        return 1;

    if(atomic_load_explicit(&finished, memory_order_acquire)) {
        double elapsed = (end.tv_sec - start.tv_sec)+ (end.tv_nsec - start.tv_nsec) / 1e9;
        printf("Execution time: %.6f seconds\n", elapsed);
    } else {
        printf("No matching nonce found!\n");
        return 1;
    }

    
    return 0;    
}
