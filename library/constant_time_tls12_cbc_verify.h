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

/** Verify a TLS 1.2 CBC plaintext in constant time.
 *
 * \param mac_key           The key for MAC verification.
 *                          It must be exportable.
 * \param mac_alg           The algorithm to use for the MAC.
 *                          It must be an HMAC algorithm.
 * \param add_data          Additional data to authenticate.
 *                          The last two bytes are updated with the length of
 *                          the payload.
 * \param add_data_len      The length of \p add_data in bytes.
 *                          It must be at least 2, otherwise the behavior is
 *                          undefined.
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
 * \retval A negative error code if the calculation failed (e.g. due to
 *         an accelerator failure, or because the key is not valid).
 */
psa_status_t mbedtls_ct_tls_cbc_unpad_and_verify(
    mbedtls_svc_key_id_t mac_key, psa_algorithm_t mac_alg,
    unsigned char *add_data, size_t add_data_len,
    const unsigned char *data, size_t data_length,
    unsigned *p_correct, size_t *p_payload_len);

#endif /* defined(MBEDTLS_SSL_SOME_SUITES_USE_CBC) */

#endif /* MBEDTLS_CONSTANT_TIME_TLS12_CBC_UNPAD_H */
