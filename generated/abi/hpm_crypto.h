/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (c) Jonathan D.A. Jewell <j.d.a.jewell@open.ac.uk> */
/*
 * hpm_crypto.h — C ABI for hpm-crypto-rsr (HMAC-SHA256 + RS256 + base64url).
 *
 * Hand-maintained to match the `export fn` surface of
 * ffi/zig/src/main.zig; keep the two in step. Lengths are byte counts.
 * Buffers are caller-owned; nothing returned here needs freeing.
 */
#ifndef HPM_CRYPTO_H
#define HPM_CRYPTO_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verify an HMAC-SHA256 signature in constant time.
 * sig must be the raw 32-byte MAC. Returns 1 on match, 0 on mismatch
 * (including sig_len != 32). */
int hpm_crypto_hmac_sha256_verify(const unsigned char *secret_ptr,
                                  size_t secret_len,
                                  const unsigned char *body_ptr,
                                  size_t body_len,
                                  const unsigned char *sig_ptr,
                                  size_t sig_len);

/* Encode to base64url without padding. If out_ptr is NULL or out_cap is
 * too small, returns the required size without writing; otherwise
 * returns the bytes written. Returns -1 on a NULL input pointer with
 * non-zero length. */
ptrdiff_t hpm_crypto_base64url_encode(const unsigned char *in_ptr,
                                      size_t in_len,
                                      unsigned char *out_ptr,
                                      size_t out_cap);

/* Decode base64url. Same size-query convention as encode. Returns -1
 * on any character outside the base64url alphabet, or on a length
 * congruent to 1 mod 4. */
ptrdiff_t hpm_crypto_base64url_decode(const unsigned char *in_ptr,
                                      size_t in_len,
                                      unsigned char *out_ptr,
                                      size_t out_cap);

/* RSASSA-PKCS1-v1_5 sign with SHA-256, RSA-2048. The key is an
 * unencrypted PKCS#8 PEM. Returns 256 on success (or as a size query
 * when sig_out is NULL / sig_cap < 256), -1 on error. */
ptrdiff_t hpm_crypto_rs256_sign(const unsigned char *pkcs8_pem_ptr,
                                size_t pkcs8_pem_len,
                                const unsigned char *msg_ptr,
                                size_t msg_len,
                                unsigned char *sig_out,
                                size_t sig_cap);

/* RSASSA-PKCS1-v1_5 verify with SHA-256, RSA-2048. The public key is
 * raw (n, e) components; n must be 256 bytes and sig 256 bytes.
 * Returns 1 on match, 0 on mismatch or bad input. */
int hpm_crypto_rs256_verify(const unsigned char *n_ptr, size_t n_len,
                            const unsigned char *e_ptr, size_t e_len,
                            const unsigned char *msg_ptr, size_t msg_len,
                            const unsigned char *sig_ptr, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* HPM_CRYPTO_H */
