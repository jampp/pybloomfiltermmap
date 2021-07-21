#ifndef __BLOOMFILTER_H
#define __BLOOMFILTER_H 1

#include <stdlib.h>

#include "mmapbitarray.h"
#define BF_CURRENT_VERSION 2
#define HASH64_THRESHOLD   0x7fffffff  // Max 32bits value with some margin to avoid collisions

struct _BloomFilter {
    uint64_t max_num_elem;
    double error_rate;
    uint32_t num_hashes;
    uint32_t hash_seeds[256];
    /* All of the bit data is already in here. */
    MBArray * array;
    unsigned char bf_version;
    unsigned char count_correct;
    uint64_t elem_count;
    uint32_t reserved[32];
};

typedef struct {
    uint64_t nhash;
    char * shash;
} Key;

typedef struct _BloomFilter BloomFilter;

/* Create a bloom filter without a memory-mapped file backing it */
BloomFilter *bloomfilter_Create_Malloc(uint64_t max_num_elem, double error_rate,
                                BTYPE num_bits, uint32_t *hash_seeds, uint32_t num_hashes, unsigned char bf_version);

/* Create a bloom filter with a memory-mapped file backing it */
BloomFilter *bloomfilter_Create_Mmap(uint64_t max_num_elem, double error_rate,
                                const char * file, BTYPE num_bits, int oflags, int perms,
                                uint32_t *hash_seeds, uint32_t num_hashes, unsigned char bf_version);

void bloomfilter_Destroy(BloomFilter * bf);

int bloomfilter_Update(BloomFilter * bf, char * data, int size);

BloomFilter * bloomfilter_Copy_Template(BloomFilter * src, char * filename, int perms);

/* A lot of this is inlined.. */
BTYPE _hash_char32(uint32_t hash_seed, Key * key);
BTYPE _hash_char64(uint32_t hash_seed, Key * key);

BTYPE _hash_long32(uint32_t hash_seed, Key * key);
BTYPE _hash_long64(uint32_t hash_seed, Key * key);


static inline int bloomfilter_Add(BloomFilter * bf, Key * key)
{
    register BTYPE mod = bf->array->bits;
    register int i;
    register int result = 1;
    register BTYPE hash_res;

    if (bf->bf_version >= 2 && mod >= HASH64_THRESHOLD) {
        if (key->shash == NULL) {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                hash_res = _hash_long64(bf->hash_seeds[i], key) % mod;
                if (result && !mbarray_Test(bf->array, hash_res)) {
                    result = 0;
                }
                if (mbarray_Set(bf->array, hash_res)) {
                    return 2;
                }
            }
        } else {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                hash_res = _hash_char64(bf->hash_seeds[i], key) % mod;
                if (result && !mbarray_Test(bf->array, hash_res)) {
                    result = 0;
                }
                if (mbarray_Set(bf->array, hash_res)) {
                    return 2;
                }
            }
        }
    } else {
        if (key->shash == NULL) {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                hash_res = _hash_long32(bf->hash_seeds[i], key) % mod;
                if (result && !mbarray_Test(bf->array, hash_res)) {
                    result = 0;
                }
                if (mbarray_Set(bf->array, hash_res)) {
                    return 2;
                }
            }
        } else {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                hash_res = _hash_char32(bf->hash_seeds[i], key) % mod;
                if (result && !mbarray_Test(bf->array, hash_res)) {
                    result = 0;
                }
                if (mbarray_Set(bf->array, hash_res)) {
                    return 2;
                }
            }
        }
    }

    if (!result && bf->count_correct) {
        bf->elem_count ++;
    }
    return result;
}
__attribute__((always_inline))


static inline int bloomfilter_Test(BloomFilter * bf, Key * key)
{
    register BTYPE mod = bf->array->bits;
    register int i;

    if (bf->bf_version >= 2 && mod >= HASH64_THRESHOLD) {
        if (key->shash == NULL) {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                if (!mbarray_Test(bf->array, _hash_long64(bf->hash_seeds[i], key) % mod)) {
                    return 0;
                }
            }
        } else {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                if (!mbarray_Test(bf->array, _hash_char64(bf->hash_seeds[i], key) % mod)) {
                    return 0;
                }
            }
        }
    } else {
        if (key->shash == NULL) {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                if (!mbarray_Test(bf->array, _hash_long32(bf->hash_seeds[i], key) % mod)) {
                    return 0;
                }
            }
        } else {
            for (i = bf->num_hashes - 1; i >= 0; --i) {
                if (!mbarray_Test(bf->array, _hash_char32(bf->hash_seeds[i], key) % mod)) {
                    return 0;
                }
            }
        }
    }

    return 1;
}
__attribute__((always_inline))




#endif
