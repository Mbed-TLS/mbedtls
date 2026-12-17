/* TLS 1.2 CBC unpad and verify.
 *
 * RFC 5246 §6.2.3.2
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "constant_time_tls12_cbc_verify.h"

#if defined(MBEDTLS_SSL_SOME_SUITES_USE_CBC)

#include <psa/crypto.h>
#include "constant_time_internal.h" // for internal mbedtls_ct_xxx functions
#include "mbedtls/constant_time.h"

/* Determine buffer sizes suitable for all supported hashes. */
/* Enumerate the supported hashes in decreasing order of OUTPUT size. */
#if defined(PSA_WANT_ALG_SHA_384)
#define MAX_MAC_LENGTH PSA_HASH_LENGTH(PSA_ALG_SHA_384)
#elif defined(PSA_WANT_ALG_SHA_256)
#define MAX_MAC_LENGTH PSA_HASH_LENGTH(PSA_ALG_SHA_256)
#elif defined(PSA_WANT_ALG_SHA_1)
#define MAX_MAC_LENGTH PSA_HASH_LENGTH(PSA_ALG_SHA_1)
#endif

/* Enumerate the supported hashes in decreasing order of BLOCK size. */
#if defined(PSA_WANT_ALG_SHA_384)
#define MAX_HASH_BLOCK_LENGTH PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHA_384)
#elif defined(PSA_WANT_ALG_SHA_256)
#define MAX_HASH_BLOCK_LENGTH PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHA_256)
#elif defined(PSA_WANT_ALG_SHA_1)
#define MAX_HASH_BLOCK_LENGTH PSA_HASH_BLOCK_LENGTH(PSA_ALG_SHA_1)
#endif

MBEDTLS_STATIC_TESTABLE
psa_status_t mbedtls_ct_hmac(mbedtls_svc_key_id_t key,
                             psa_algorithm_t mac_alg,
                             const unsigned char *prefix,
                             size_t prefix_len,
                             const unsigned char *data,
                             size_t data_len_secret,
                             size_t min_data_len,
                             size_t max_data_len,
                             unsigned char *output)
{
    /*
     * This function breaks the HMAC abstraction and uses psa_hash_clone()
     * extension in order to get constant-flow behaviour.
     *
     * HMAC(msg) is defined as HASH(okey + HASH(ikey + msg)) where + means
     * concatenation, and okey/ikey are the XOR of the key with some fixed bit
     * patterns (see RFC 2104, sec. 2).
     *
     * We'll first compute ikey/okey, then inner_hash = HASH(ikey + msg) by
     * hashing up to minlen, then cloning the context, and for each byte up
     * to maxlen finishing up the hash computation, keeping only the
     * correct result.
     *
     * Then we only need to compute HASH(okey + inner_hash) and we're done.
     */
    psa_algorithm_t hash_alg = PSA_ALG_HMAC_GET_HASH(mac_alg);
    const size_t block_size = PSA_HASH_BLOCK_LENGTH(hash_alg);
    unsigned char key_buf[MAX_HASH_BLOCK_LENGTH];
    unsigned char data_len_encoded[2];
    const size_t hash_size = PSA_HASH_LENGTH(hash_alg);
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    size_t hash_length;

    unsigned char aux_out[PSA_HASH_MAX_SIZE];
    psa_hash_operation_t aux_operation = PSA_HASH_OPERATION_INIT;
    size_t offset;
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;

    size_t mac_key_length;
    size_t i;

#define PSA_CHK(func_call)        \
    do {                            \
        status = (func_call);       \
        if (status != PSA_SUCCESS) \
        goto cleanup;           \
    } while (0)

    PSA_CHK(psa_export_key(key, key_buf, sizeof(key_buf), &mac_key_length));
    /* In principle, this function works as long as the key is shorter
     * than the block size. But TLS only ever uses a key that has the same
     * length as the MAC. To simplify reasoning and testing, insist on
     * that specific key size. */
    if (mac_key_length != hash_size) {
        status = PSA_ERROR_INVALID_ARGUMENT;
        goto cleanup;
    }

    /* Calculate ikey */
    for (i = 0; i < mac_key_length; i++) {
        key_buf[i] = (unsigned char) (key_buf[i] ^ 0x36);
    }
    for (; i < block_size; ++i) {
        key_buf[i] = 0x36;
    }

    PSA_CHK(psa_hash_setup(&operation, hash_alg));

    /* Now compute inner_hash = HASH(ikey + msg) */
    PSA_CHK(psa_hash_update(&operation, key_buf, block_size));
    PSA_CHK(psa_hash_update(&operation, prefix, prefix_len));
    MBEDTLS_PUT_UINT16_BE((uint16_t) data_len_secret, data_len_encoded, 0);
    PSA_CHK(psa_hash_update(&operation, data_len_encoded, sizeof(data_len_encoded)));
    PSA_CHK(psa_hash_update(&operation, data, min_data_len));

    /* Fill the hash buffer in advance with something that is
     * not a valid hash (barring an attack on the hash and
     * deliberately-crafted input), in case the caller doesn't
     * check the return status properly. */
    memset(output, '!', hash_size);

    /* For each possible length, compute the hash up to that point */
    for (offset = min_data_len; offset <= max_data_len; offset++) {
        PSA_CHK(psa_hash_clone(&operation, &aux_operation));
        PSA_CHK(psa_hash_finish(&aux_operation, aux_out,
                                PSA_HASH_MAX_SIZE, &hash_length));
        /* Keep only the correct inner_hash in the output buffer */
        mbedtls_ct_memcpy_if(mbedtls_ct_uint_eq(offset, data_len_secret),
                             output, aux_out, NULL, hash_size);

        if (offset < max_data_len) {
            PSA_CHK(psa_hash_update(&operation, data + offset, 1));
        }
    }

    /* Abort current operation to prepare for final operation */
    PSA_CHK(psa_hash_abort(&operation));

    /* Calculate okey */
    for (i = 0; i < mac_key_length; i++) {
        key_buf[i] = (unsigned char) ((key_buf[i] ^ 0x36) ^ 0x5C);
    }
    for (; i < block_size; ++i) {
        key_buf[i] = 0x5C;
    }

    /* Now compute HASH(okey + inner_hash) */
    PSA_CHK(psa_hash_setup(&operation, hash_alg));
    PSA_CHK(psa_hash_update(&operation, key_buf, block_size));
    PSA_CHK(psa_hash_update(&operation, output, hash_size));
    PSA_CHK(psa_hash_finish(&operation, output, hash_size, &hash_length));

#undef PSA_CHK

cleanup:
    mbedtls_platform_zeroize(key_buf, MAX_HASH_BLOCK_LENGTH);
    mbedtls_platform_zeroize(data_len_encoded, sizeof(data_len_encoded));
    mbedtls_platform_zeroize(aux_out, PSA_HASH_MAX_SIZE);

    psa_hash_abort(&operation);
    psa_hash_abort(&aux_operation);
    return status;
}

#undef MAX_HASH_BLOCK_LENGTH

psa_status_t mbedtls_ct_tls_cbc_unpad_and_verify(
    mbedtls_svc_key_id_t mac_key, psa_algorithm_t mac_alg,
    const unsigned char *prefix, size_t prefix_length,
    const unsigned char *data, size_t data_length,
    unsigned *p_correct, size_t *p_payload_len)
{
    size_t mac_length;
    switch (mac_alg) {
#if defined(PSA_WANT_ALG_SHA_1)
        case PSA_ALG_HMAC(PSA_ALG_SHA_1):
            mac_length = PSA_HASH_LENGTH(PSA_ALG_SHA_1);
            break;
#endif
#if defined(PSA_WANT_ALG_SHA_256)
        case PSA_ALG_HMAC(PSA_ALG_SHA_256):
            mac_length = PSA_HASH_LENGTH(PSA_ALG_SHA_256);
            break;
#endif
#if defined(PSA_WANT_ALG_SHA_384)
        case PSA_ALG_HMAC(PSA_ALG_SHA_384):
            mac_length = PSA_HASH_LENGTH(PSA_ALG_SHA_384);
            break;
#endif
        default:
            return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (data_length < mac_length + 1) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (data_length > 65535) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    size_t padlen = data[data_length - 1];

    mbedtls_ct_condition_t correct = mbedtls_ct_uint_ge(
        data_length,
        mac_length + padlen + 1);
    padlen  = mbedtls_ct_size_if_else_0(correct, padlen);

    /* At this point:
     * - If correct is true, then we have checked that
     *   data_length >= mac_length + padlen + 1 (initial value of correct).
     * - If correct is false, then padlen = 0 and we have checked that
     *   data_length >= mac_length + 1 (first length check above).
     * Thus data_length >= mac_length + padlen + 1 in all cases.
     */

    padlen++;

    /* Now data_length >= mac_length + padlen. */

    /* The padding check involves a series of up to 256
     * consecutive memory reads at the end of the record
     * plaintext buffer. In order to hide the length and
     * validity of the padding, always perform exactly
     * `min(256,plaintext_len)` reads (but take into account
     * only the last `padlen` bytes for the padding check). */
    size_t pad_count = 0;
    volatile const unsigned char * const check = data;

    /* Index of first padding byte; it has been ensured above
     * that the subtraction is safe. */
    size_t const padding_idx = data_length - padlen;
    size_t const num_checks = data_length <= 256 ? data_length : 256;
    size_t const start_idx = data_length - num_checks;
    size_t idx;

    for (idx = start_idx; idx < data_length; idx++) {
        /* pad_count += (idx >= padding_idx) &&
         *              (check[idx] == padlen - 1);
         */
        const mbedtls_ct_condition_t a = mbedtls_ct_uint_ge(idx, padding_idx);
        size_t increment = mbedtls_ct_size_if_else_0(a, 1);
        const mbedtls_ct_condition_t b = mbedtls_ct_uint_eq(check[idx], padlen - 1);
        increment = mbedtls_ct_size_if_else_0(b, increment);
        pad_count += increment;
    }
    correct = mbedtls_ct_bool_and(mbedtls_ct_uint_eq(pad_count, padlen), correct);

    padlen = mbedtls_ct_size_if_else_0(correct, padlen);

    /* Before the last assignment to padlen, we had
     * data_length >= mac_length + padlen + 1. Now padlen may have shrunk to 0.
     * Whether it changed or not, we still have
     * data_length >= mac_length + padlen + 1. */

    size_t payload_len = data_length - padlen - mac_length;

    unsigned char mac_expect[MAX_MAC_LENGTH] = { 0 };
    unsigned char mac_peer[MAX_MAC_LENGTH] = { 0 };

    /*
     * The next two sizes are the minimum and maximum values of
     * payload_length over all padlen values.
     */
    const size_t max_len = data_length - mac_length;
    const size_t min_len = (max_len > 256) ? max_len - 256 : 0;

    psa_status_t status = mbedtls_ct_hmac(mac_key, mac_alg,
                                          prefix, prefix_length,
                                          data, payload_len,
                                          min_len, max_len,
                                          mac_expect);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    mbedtls_ct_memcpy_offset(mac_peer, data,
                             payload_len,
                             min_len, max_len,
                             mac_length);

    mbedtls_ct_condition_t mac_bad =
        mbedtls_ct_bool(mbedtls_ct_memcmp(mac_peer, mac_expect, mac_length));
    correct = mbedtls_ct_bool_and(correct, mbedtls_ct_bool_not(mac_bad));

    *p_correct = (unsigned) correct;

exit:
    mbedtls_platform_zeroize(mac_peer, mac_length);
    mbedtls_platform_zeroize(mac_expect, mac_length);
    *p_payload_len = payload_len;
    return status;
}

#endif /* MBEDTLS_SSL_SOME_SUITES_USE_CBC */
