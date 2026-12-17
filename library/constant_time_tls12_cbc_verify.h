/**
 * \file constant_time_tls12_cbc_verify.h
 *
 * \brief TLS 1.2 CBC unpadding
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef MBEDTLS_CONSTANT_TIME_TLS12_CBC_UNPAD_H
#define MBEDTLS_CONSTANT_TIME_TLS12_CBC_UNPAD_H

#include "mbedtls_common.h"
#include "ssl_misc.h"           /* for MBEDTLS_SSL_SOME_SUITES_USE_CBC */

#if defined(MBEDTLS_SSL_SOME_SUITES_USE_CBC)

#if defined(MBEDTLS_TEST_HOOKS)
/** Compute the HMAC of variable-length data with constant flow.
 *
 * This function computes the HMAC of the concatenation of \p prefix,
 * \c data_len_encoded and \p data, where \c data_len_encoded is the
 * 2-byte big-endian encoding of \p data_len_secret.
 * It does so with a code flow and memory access pattern that does not
 * depend on \p data_len_secret, but only on \p min_data_len and \p
 * max_data_len. In particular, this function always reads exactly \p
 * max_data_len bytes from \p data.
 *
 * \param key               The HMAC key.
 *                          It must be exportable.
 *                          It must be have the same length as the MAC.
 * \param mac_alg           The algorithm to use for the MAC.
 *                          It must be one of HMAC-SHA-1, HMAC-SHA-256
 *                          or HMAC-SHA-384.
 * \param prefix            Additional data to authenticate.
 * \param prefix_len        The length of \p prefix in bytes.
 * \param data              The buffer containing the second part of the
 *                          message. This must point to a readable buffer
 *                          of \p max_data_len bytes.
 * \param data_len_secret   The length of the data to process in \p data.
 *                          This must be no less than \p min_data_len and no
 *                          greater than \p max_data_len.
 *                          It must be at most 65535.
 * \param min_data_len      The minimal length of the second part of the
 *                          message, read from \p data.
 * \param max_data_len      The maximal length of the second part of the
 *                          message, read from \p data.
 * \param output            The HMAC will be written here. This must point to
 *                          a writable buffer of sufficient size to hold the
 *                          HMAC value.
 *
 * \retval #PSA_SUCCESS on success.
 * \retval A negative error code if the calculation failed (due to
 *         invalid parameters or to an operational error).
 */
psa_status_t mbedtls_ct_hmac(mbedtls_svc_key_id_t key,
                             psa_algorithm_t mac_alg,
                             const unsigned char *prefix,
                             size_t prefix_len,
                             const unsigned char *data,
                             size_t data_len_secret,
                             size_t min_data_len,
                             size_t max_data_len,
                             unsigned char *output);
#endif /* MBEDTLS_TEST_HOOKS */

/** Verify a TLS 1.2 CBC plaintext in constant time.
 *
 * The input must be parseable as `payload + MAC + padding` as described in
 * RFC 5246 §6.2.3.2: valid padding consists of n + 1 bytes with the value n,
 * where n can be any value between 0 and 255.
 *
 * The MAC is calculated over `prefix + len + payload`
 * where `len` is the length of payload encoded as two bytes in big-endian
 * order,
 *
 * \param mac_key           The key for MAC verification.
 *                          It must be exportable.
 *                          It must be have the same length as the MAC.
 * \param mac_alg           The algorithm to use for the MAC.
 *                          It must be one of HMAC-SHA-1, HMAC-SHA-256
 *                          or HMAC-SHA-384.
 * \param prefix            Additional data to authenticate.
 * \param prefix_length     The length of \p prefix in bytes.
 * \param[in] data          Buffer containing the plaintext, which is parsed as
 *                          payload + MAC + padding.
 * \param data_length       Length of \p data in bytes.
 *                          It must be at most 65535.
 * \param[out] p_correct    On success, 0 if the padding or MAC was wrong.
 *                          Nonzero if the padding and MAC were correct.
 * \param[out] p_payload_len On success, the length of the payload in bytes.
 *                          Unspecified on error or if the padding or MAC
 *                          was wrong.
 *
 * \retval #PSA_SUCCESS on success, meaning that the calculation completed
 *          without error. Wrong padding or a wrong MAC is considered a success.
 * \retval A negative error code if the calculation failed (due to
 *         invalid parameters or to an operational error).
 */
psa_status_t mbedtls_ct_tls_cbc_unpad_and_verify(
    mbedtls_svc_key_id_t mac_key, psa_algorithm_t mac_alg,
    const unsigned char *prefix, size_t prefix_length,
    const unsigned char *data, size_t data_length,
    unsigned *p_correct, size_t *p_payload_len);
#endif /* defined(MBEDTLS_SSL_SOME_SUITES_USE_CBC) */

#endif /* MBEDTLS_CONSTANT_TIME_TLS12_CBC_UNPAD_H */
