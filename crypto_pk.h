// Public key arithmetic for the crypto accelerator: modular exponentiation and elliptic curve point multiplication
// (NIST P-256, P-384, P-521).  Portable C++ (32 bit limbs, Montgomery), no libraries.  Big numbers are big endian byte arrays.
// Not constant time: the host is trusted, but a process on it that can time the device could learn a private scalar.
#pragma once

#include <cstddef>
#include <cstdint>

// curve numbers are BearSSL's / TLS's (RFC 8422)
#define PK_CURVE_P256 23
#define PK_CURVE_P384 24
#define PK_CURVE_P521 25

#define PK_OK       0
#define PK_BAD      1  // an operand is no good: even or tiny modulus, base >= modulus, a point not on the curve, an unknown curve
#define PK_INFINITY 2  // the result is the point at infinity
#define PK_INVALID  3  // pk_ecdsa: the signature is not valid

// bytes in a coordinate of the curve, or 0 if there is no such curve
size_t pk_field_len(int curve);

// out[nlen] = b ^ e mod n.  n must be odd, b < n (b is blen = nlen bytes).  out may be b.
int pk_modexp(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *b, uint8_t *out);

// out = x * A (+ y * B if B is not null); points are uncompressed (04 || X || Y), 1 + 2 * pk_field_len() bytes, and are
// checked to be on the curve; the scalars are big endian of any length.  out may be A or B.
int pk_ec(int curve, const uint8_t *A, const uint8_t *B, const uint8_t *x, size_t xlen, const uint8_t *y, size_t ylen, uint8_t *out);

// ECDSA verification: Q is the public key (an uncompressed point), hash the message digest (any length, cut to the order's
// size as the standard says), r and s the raw signature values, rlen bytes each.  PK_OK if it verifies, PK_INVALID if not,
// PK_BAD for a key that is not on the curve or an unknown curve.
int pk_ecdsa(int curve, const uint8_t *Q, const uint8_t *hash, size_t hlen, const uint8_t *r, const uint8_t *s, size_t rlen);
