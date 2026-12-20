#include <string.h>
#include <stdio.h>
#include <assert.h>


int hex_to_int(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}


void print_bytes(const unsigned char data[], size_t length) { 
    for(size_t i=0;i<length;i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}


int prepare_suffix(const char suffix[], unsigned char target[]) {
    /*
    Converts a lowercase hexadecimal suffix into bytes

    suffix: a string of 1-40 hexadecimal characters
    target: output buffer that conatins maximum 20 bytes

    Returns 1 on success, or 0 if the suffix is invalid.
    An odd-length suffix starts with a single digit in the first byte.

    // ex: suffix = "abcded" => target = {0xAB, 0xCD, 0XEF}
    // ex: suffix = "abcde" => target = {0xA, 0xBC, 0XDE}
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


void test_prepare_suffix() {
    const char suffix1[] = "abcde";
    unsigned char target1[20] = {0};

    int result1 = prepare_suffix(suffix1, target1);
    assert(result1==1);
    assert(memcmp(target1, (unsigned char[]){0x0A, 0xBC, 0xDE}, 3)==0);

    const char suffix2[] = "abcdef";
    unsigned char target2[20] = {0};

    int result2 = prepare_suffix(suffix2, target2);
    assert(result2==1);
    assert(memcmp(target2, (unsigned char[]){0xAB, 0xCD, 0xEF}, 3)==0);
}

void test_matches_suffix() {
    const unsigned char suffix1[] = {0xA, 0x0B, 0XCD};
    const unsigned char suffix2[] = {0xA, 0xBF, 0XCD};
    const size_t length = 5;
    unsigned char digest[20] = {0};
    for (size_t i=0; i<(length+1)/2;i++) {
        digest[20-(length+1)/2+i] = suffix1[i];
    }
    assert(matches_suffix(digest, suffix2, length) == 0);
    assert(matches_suffix(digest, suffix1, length) == 1);
    digest[20-(length+1)/2] = 0xFA;
    assert(matches_suffix(digest, suffix1, length) == 1);

}

int main(void) {
    test_prepare_suffix();
    test_matches_suffix();
    printf("All tests passed. The last version(3rd) works!\n");
    return 0;
}