// Crypto accelerator, see crypto.h
#if defined(KEK_WITH_CRYPTO) && KEK_WITH_CRYPTO

#include <cstring>
#include <vector>

#include "bus.h"
#include "cpu.h"
#include "crypto.h"
#include "crypto_pk.h"
#include "log.h"

#if defined(__linux__) && __has_include(<linux/if_alg.h>)
#define CRYPTO_HAVE_AF_ALG 1
#include <linux/if_alg.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

// ---------------------------------------------------------------- software backend

namespace {

const uint32_t k256[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

inline uint32_t ror32(const uint32_t v, const int n) { return (v >> n) | (v << (32 - n)); }

void sha256_block(uint32_t h[8], const uint8_t *p)
{
	uint32_t w[64];
	for(int i=0; i<16; i++)
		w[i] = (uint32_t(p[i * 4]) << 24) | (uint32_t(p[i * 4 + 1]) << 16) | (uint32_t(p[i * 4 + 2]) << 8) | p[i * 4 + 3];
	for(int i=16; i<64; i++) {
		uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
	for(int i=0; i<64; i++) {
		uint32_t t1 = hh + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + k256[i] + w[i];
		uint32_t t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

struct aes_tables {
	uint8_t sbox[256], inv[256];
	aes_tables() {
		uint8_t p = 1, q = 1;
		do {
			p = p ^ (p << 1) ^ ((p & 0x80) ? 0x1b : 0);
			q ^= q << 1; q ^= q << 2; q ^= q << 4;
			if (q & 0x80) q ^= 0x09;
			uint8_t x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
			sbox[p] = x ^ 0x63;
		} while (p != 1);
		sbox[0] = 0x63;
		for(int i=0; i<256; i++)
			inv[sbox[i]] = i;
	}
};
const aes_tables aes_t;

inline uint8_t xt(const uint8_t x) { return (x << 1) ^ ((x & 0x80) ? 0x1b : 0); }
inline uint8_t gmul(uint8_t a, uint8_t b) { uint8_t r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; }

struct aes_ctx {
	uint8_t rk[15][16];
	int     rounds;

	void set_key(const uint8_t *key, const int key_len) {  // 16 or 32
		const int nk = key_len / 4;
		rounds = nk + 6;
		uint8_t w[60][4];
		memcpy(w, key, key_len);
		uint8_t rc = 1;
		for(int i=nk; i<4*(rounds+1); i++) {
			uint8_t t[4]; memcpy(t, w[i - 1], 4);
			if (i % nk == 0) {
				uint8_t x = t[0]; t[0] = aes_t.sbox[t[1]] ^ rc; t[1] = aes_t.sbox[t[2]]; t[2] = aes_t.sbox[t[3]]; t[3] = aes_t.sbox[x];
				rc = xt(rc);
			}
			else if (nk > 6 && i % nk == 4) {
				for(int j=0; j<4; j++) t[j] = aes_t.sbox[t[j]];
			}
			for(int j=0; j<4; j++) w[i][j] = w[i - nk][j] ^ t[j];
		}
		for(int r=0; r<=rounds; r++) memcpy(rk[r], w[r * 4], 16);
	}

	static void add(uint8_t s[16], const uint8_t k[16]) { for(int i=0; i<16; i++) s[i] ^= k[i]; }

	void encrypt(uint8_t s[16]) const {
		add(s, rk[0]);
		for(int r=1; r<=rounds; r++) {
			uint8_t t[16];
			for(int c=0; c<4; c++) for(int row=0; row<4; row++)  // sub + shift rows
				t[c * 4 + row] = aes_t.sbox[s[((c + row) & 3) * 4 + row]];
			if (r != rounds) {
				for(int c=0; c<4; c++) {
					const uint8_t *a = &t[c * 4];
					s[c * 4 + 0] = xt(a[0]) ^ (xt(a[1]) ^ a[1]) ^ a[2] ^ a[3];
					s[c * 4 + 1] = a[0] ^ xt(a[1]) ^ (xt(a[2]) ^ a[2]) ^ a[3];
					s[c * 4 + 2] = a[0] ^ a[1] ^ xt(a[2]) ^ (xt(a[3]) ^ a[3]);
					s[c * 4 + 3] = (xt(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xt(a[3]);
				}
			}
			else memcpy(s, t, 16);
			add(s, rk[r]);
		}
	}

	void decrypt(uint8_t s[16]) const {
		add(s, rk[rounds]);
		for(int r=rounds-1; r>=0; r--) {
			uint8_t t[16];
			for(int c=0; c<4; c++) for(int row=0; row<4; row++)  // inv shift + inv sub
				t[((c + row) & 3) * 4 + row] = aes_t.inv[s[c * 4 + row]];
			add(t, rk[r]);
			if (r != 0) {
				for(int c=0; c<4; c++) {
					const uint8_t *a = &t[c * 4];
					s[c * 4 + 0] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
					s[c * 4 + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
					s[c * 4 + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
					s[c * 4 + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
				}
			}
			else memcpy(s, t, 16);
		}
	}
};

bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; for(size_t i=0; i<n; i++) d |= a[i] ^ b[i]; return d == 0; }

// ---- AES-GCM (NIST SP 800-38D), bitwise GHASH multiply: simple, portable
struct u128 { uint64_t hi, lo; };
u128 load_be128(const uint8_t *p) { u128 r { 0, 0 }; for(int i=0; i<8; i++) { r.hi = (r.hi << 8) | p[i]; r.lo = (r.lo << 8) | p[8 + i]; } return r; }
void store_be128(const u128 & v, uint8_t *p) { for(int i=0; i<8; i++) { p[i] = v.hi >> (56 - i * 8); p[8 + i] = v.lo >> (56 - i * 8); } }
u128 gf_mul(const u128 & x, const u128 & y)
{
	u128 z { 0, 0 }, v = y;
	for(int i=0; i<128; i++) {
		const bool bit = i < 64 ? (x.hi >> (63 - i)) & 1 : (x.lo >> (127 - i)) & 1;
		if (bit) { z.hi ^= v.hi; z.lo ^= v.lo; }
		const bool lsb = v.lo & 1;
		v.lo = (v.lo >> 1) | (v.hi << 63);
		v.hi >>= 1;
		if (lsb) v.hi ^= 0xE100000000000000ULL;
	}
	return z;
}
void ghash_update(u128 & y, const u128 & h, const uint8_t *p, size_t n)  // zero pads the last block
{
	for(size_t o=0; o<n; o+=16) {
		uint8_t blk[16] { };
		memcpy(blk, p + o, n - o < 16 ? n - o : 16);
		u128 b = load_be128(blk);
		y.hi ^= b.hi; y.lo ^= b.lo;
		y = gf_mul(y, h);
	}
}

int gcm(const bool decrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16])
{
	if (key_len != 16 && key_len != 32) return -1;
	aes_ctx ctx; ctx.set_key(key, key_len);
	uint8_t zero[16] { };
	ctx.encrypt(zero);  // H
	const u128 h = load_be128(zero);

	// tag = GHASH(A, C) ^ E(J0), computed over the ciphertext
	auto compute_tag = [&](const uint8_t *ct, uint8_t t[16]) {
		u128 y { 0, 0 };
		ghash_update(y, h, aad, aad_len);
		ghash_update(y, h, ct, len);
		uint8_t lens[16];
		const uint64_t a_bits = uint64_t(aad_len) * 8, c_bits = uint64_t(len) * 8;
		for(int i=0; i<8; i++) { lens[i] = a_bits >> (56 - i * 8); lens[8 + i] = c_bits >> (56 - i * 8); }
		ghash_update(y, h, lens, 16);
		uint8_t s[16]; store_be128(y, s);
		uint8_t j0[16]; memcpy(j0, nonce, 12); j0[12] = j0[13] = j0[14] = 0; j0[15] = 1;
		ctx.encrypt(j0);
		for(int i=0; i<16; i++) t[i] = s[i] ^ j0[i];
	};
	auto ctr_xor = [&]() {
		uint32_t counter = 2;
		for(size_t o=0; o<len; o+=16, counter++) {
			uint8_t ks[16];
			memcpy(ks, nonce, 12);
			ks[12] = counter >> 24; ks[13] = counter >> 16; ks[14] = counter >> 8; ks[15] = counter;
			ctx.encrypt(ks);
			for(size_t i=0; i<16 && o+i<len; i++) out[o + i] = in[o + i] ^ ks[i];
		}
	};

	if (decrypt) {
		uint8_t t[16];
		compute_tag(in, t);
		if (!ct_equal(t, tag, 16)) return 1;
		ctr_xor();
	}
	else {
		ctr_xor();
		compute_tag(out, tag);
	}
	return 0;
}

// ---- ChaCha20 + Poly1305 (RFC 8439)
inline uint32_t rol32(const uint32_t v, const int n) { return (v << n) | (v >> (32 - n)); }
inline uint32_t le32(const uint8_t *p) { return p[0] | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24); }
inline void put_le32(uint8_t *p, const uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

void chacha_block(const uint8_t key[32], const uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
	uint32_t st[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }, x[16];
	for(int i=0; i<8; i++) st[4 + i] = le32(key + i * 4);
	st[12] = counter;
	for(int i=0; i<3; i++) st[13 + i] = le32(nonce + i * 4);
	memcpy(x, st, sizeof x);
#define QR(a, b, c, d) x[a] += x[b]; x[d] = rol32(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = rol32(x[b] ^ x[c], 12); \
		x[a] += x[b]; x[d] = rol32(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = rol32(x[b] ^ x[c], 7);
	for(int i=0; i<10; i++) {
		QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15)
		QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
	}
#undef QR
	for(int i=0; i<16; i++) put_le32(out + i * 4, x[i] + st[i]);
}

void poly1305(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t tag[16])  // poly1305-donna, 26 bit limbs
{
	const uint32_t r0 = le32(key) & 0x3ffffff, r1 = (le32(key + 3) >> 2) & 0x3ffff03, r2 = (le32(key + 6) >> 4) & 0x3ffc0ff,
	               r3 = (le32(key + 9) >> 6) & 0x3f03fff, r4 = (le32(key + 12) >> 8) & 0x00fffff;
	const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
	uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

	while (n) {
		uint8_t blk[16] { };
		uint32_t hibit = 1u << 24;
		if (n >= 16) { memcpy(blk, m, 16); m += 16; n -= 16; }
		else { memcpy(blk, m, n); blk[n] = 1; hibit = 0; n = 0; }
		h0 += le32(blk) & 0x3ffffff;
		h1 += (le32(blk + 3) >> 2) & 0x3ffffff;
		h2 += (le32(blk + 6) >> 4) & 0x3ffffff;
		h3 += (le32(blk + 9) >> 6) & 0x3ffffff;
		h4 += (le32(blk + 12) >> 8) | hibit;
		uint64_t d0 = uint64_t(h0) * r0 + uint64_t(h1) * s4 + uint64_t(h2) * s3 + uint64_t(h3) * s2 + uint64_t(h4) * s1;
		uint64_t d1 = uint64_t(h0) * r1 + uint64_t(h1) * r0 + uint64_t(h2) * s4 + uint64_t(h3) * s3 + uint64_t(h4) * s2;
		uint64_t d2 = uint64_t(h0) * r2 + uint64_t(h1) * r1 + uint64_t(h2) * r0 + uint64_t(h3) * s4 + uint64_t(h4) * s3;
		uint64_t d3 = uint64_t(h0) * r3 + uint64_t(h1) * r2 + uint64_t(h2) * r1 + uint64_t(h3) * r0 + uint64_t(h4) * s4;
		uint64_t d4 = uint64_t(h0) * r4 + uint64_t(h1) * r3 + uint64_t(h2) * r2 + uint64_t(h3) * r1 + uint64_t(h4) * r0;
		uint32_t c = d0 >> 26; h0 = d0 & 0x3ffffff;
		d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
		d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
		d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
		d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
		h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
	}

	uint32_t c = h1 >> 26; h1 &= 0x3ffffff;
	h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
	h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
	h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
	h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
	h1 += c;

	uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
	uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
	uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
	uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
	uint32_t g4 = h4 + c - (1u << 26);
	uint32_t mask = (g4 >> 31) - 1;  // all ones when h >= p
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

	h0 = (h0 | (h1 << 26));
	h1 = ((h1 >> 6) | (h2 << 20));
	h2 = ((h2 >> 12) | (h3 << 14));
	h3 = ((h3 >> 18) | (h4 << 8));

	uint64_t f = uint64_t(h0) + le32(key + 16);       h0 = f;
	f = uint64_t(h1) + le32(key + 20) + (f >> 32);    h1 = f;
	f = uint64_t(h2) + le32(key + 24) + (f >> 32);    h2 = f;
	f = uint64_t(h3) + le32(key + 28) + (f >> 32);    h3 = f;
	put_le32(tag, h0); put_le32(tag + 4, h1); put_le32(tag + 8, h2); put_le32(tag + 12, h3);
}

int chapoly(const bool decrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16])
{
	if (key_len != 32) return -1;
	uint8_t block[64];
	chacha_block(key, 0, nonce, block);
	uint8_t otk[32]; memcpy(otk, block, 32);

	auto compute_tag = [&](const uint8_t *ct, uint8_t t[16]) {
		std::vector<uint8_t> mac;
		auto pad16 = [&]() { while (mac.size() % 16) mac.push_back(0); };
		mac.insert(mac.end(), aad, aad + aad_len); pad16();
		mac.insert(mac.end(), ct, ct + len); pad16();
		for(int i=0; i<8; i++) mac.push_back((uint64_t(aad_len) >> (i * 8)) & 0xff);
		for(int i=0; i<8; i++) mac.push_back((uint64_t(len) >> (i * 8)) & 0xff);
		poly1305(otk, mac.data(), mac.size(), t);
	};
	auto stream = [&]() {
		uint32_t counter = 1;
		for(size_t o=0; o<len; o+=64, counter++) {
			chacha_block(key, counter, nonce, block);
			for(size_t i=0; i<64 && o+i<len; i++) out[o + i] = in[o + i] ^ block[i];
		}
	};

	if (decrypt) {
		uint8_t t[16];
		compute_tag(in, t);
		if (!ct_equal(t, tag, 16)) return 1;
		stream();
	}
	else {
		stream();
		compute_tag(out, tag);
	}
	return 0;
}

class backend_software: public crypto_backend {
public:
	const char *name() const override { return "software"; }
	int  id() const override { return 1; }
	bool supports(const int alg) const override { return alg >= CRYPTO_ALG_SHA256 && alg <= CRYPTO_ALG_ECDSA; }

	bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) override {
		sha256_ctx c; c.init(); c.update(in, len); c.final(out);
		return true;
	}

	bool aes_ctr(const uint8_t *key, size_t key_len, uint8_t ctr[16], const uint8_t *in, uint8_t *out, size_t len) override {
		if (key_len != 16 && key_len != 32) return false;
		aes_ctx ctx; ctx.set_key(key, key_len);
		for(size_t o=0; o<len; o+=16) {
			uint8_t ks[16];
			memcpy(ks, ctr, 16);
			ctx.encrypt(ks);
			for(size_t i=0; i<16 && o+i<len; i++) out[o + i] = in[o + i] ^ ks[i];
			for(int i=15; i>=0; i--) if (++ctr[i]) break;  // 128 bit big endian increment
		}
		return true;
	}

	int aead(const int alg, const bool decrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16]) override {
		return alg == CRYPTO_ALG_AES_GCM ? gcm(decrypt, key, key_len, nonce, aad, aad_len, in, out, len, tag)
		     : alg == CRYPTO_ALG_CHACHA20_POLY1305 ? chapoly(decrypt, key, key_len, nonce, aad, aad_len, in, out, len, tag) : -1;
	}

	bool aes_cbc(const bool decrypt, const uint8_t *key, size_t key_len, uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t len) override {
		if ((key_len != 16 && key_len != 32) || len % 16) return false;
		aes_ctx ctx; ctx.set_key(key, key_len);
		for(size_t o=0; o<len; o+=16) {
			uint8_t blk[16], next_iv[16];
			memcpy(blk, in + o, 16);
			if (decrypt) {
				memcpy(next_iv, blk, 16);
				ctx.decrypt(blk);
				for(int i=0; i<16; i++) blk[i] ^= iv[i];
				memcpy(iv, next_iv, 16);
			}
			else {
				for(int i=0; i<16; i++) blk[i] ^= iv[i];
				ctx.encrypt(blk);
				memcpy(iv, blk, 16);
			}
			memcpy(out + o, blk, 16);
		}
		return true;
	}
};

#ifdef CRYPTO_HAVE_AF_ALG
// Linux kernel crypto API: uses the SoC's crypto engine when the kernel has a driver for it
class backend_af_alg: public crypto_backend {
	bool has_sha256 { false }, has_aes { false };

	static int open_alg(const char *type, const char *name, const uint8_t *key, size_t key_len) {
		int fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
		if (fd == -1) return -1;
		struct sockaddr_alg sa { };
		sa.salg_family = AF_ALG;
		strncpy(reinterpret_cast<char *>(sa.salg_type), type, sizeof(sa.salg_type) - 1);
		strncpy(reinterpret_cast<char *>(sa.salg_name), name, sizeof(sa.salg_name) - 1);
		if (bind(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof sa) == -1 ||
		    (key && setsockopt(fd, SOL_ALG, ALG_SET_KEY, key, key_len) == -1)) {
			close(fd);
			return -1;
		}
		return fd;
	}

public:
	backend_af_alg() {
		int fd = open_alg("hash", "sha256", nullptr, 0);
		if (fd != -1) { has_sha256 = true; close(fd); }
		uint8_t k[16] { };
		fd = open_alg("skcipher", "cbc(aes)", k, sizeof k);
		if (fd != -1) { has_aes = true; close(fd); }
	}
	bool usable() const { return has_sha256 || has_aes; }

	const char *name() const override { return "linux AF_ALG"; }
	int  id() const override { return 2; }
	bool supports(const int alg) const override { return (alg == CRYPTO_ALG_SHA256 && has_sha256) || (alg == CRYPTO_ALG_AES_CBC && has_aes); }

	bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) override {
		int fd = open_alg("hash", "sha256", nullptr, 0);
		if (fd == -1) return false;
		int op = accept(fd, nullptr, nullptr);
		close(fd);
		if (op == -1) return false;
		bool ok = send(op, in, len, 0) == ssize_t(len) && read(op, out, 32) == 32;
		close(op);
		return ok;
	}

	bool aes_cbc(const bool decrypt, const uint8_t *key, size_t key_len, uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t len) override {
		if ((key_len != 16 && key_len != 32) || len % 16) return false;
		if (len == 0) return true;
		int fd = open_alg("skcipher", "cbc(aes)", key, key_len);
		if (fd == -1) return false;
		int op = accept(fd, nullptr, nullptr);
		close(fd);
		if (op == -1) return false;

		uint8_t next_iv[16];
		memcpy(next_iv, decrypt ? in + len - 16 : iv, 16);  // decrypt: last ciphertext block

		alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(uint32_t)) + CMSG_SPACE(sizeof(struct af_alg_iv) + 16)] { };
		struct iovec iov { const_cast<uint8_t *>(in), len };
		struct msghdr msg { };
		msg.msg_control = cbuf; msg.msg_controllen = sizeof cbuf;
		msg.msg_iov = &iov; msg.msg_iovlen = 1;
		struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
		c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_OP; c->cmsg_len = CMSG_LEN(sizeof(uint32_t));
		*reinterpret_cast<uint32_t *>(CMSG_DATA(c)) = decrypt ? ALG_OP_DECRYPT : ALG_OP_ENCRYPT;
		c = CMSG_NXTHDR(&msg, c);
		c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_IV; c->cmsg_len = CMSG_LEN(sizeof(struct af_alg_iv) + 16);
		auto *aiv = reinterpret_cast<struct af_alg_iv *>(CMSG_DATA(c));
		aiv->ivlen = 16; memcpy(aiv->iv, iv, 16);

		bool ok = sendmsg(op, &msg, 0) == ssize_t(len);
		size_t got = 0;
		while (ok && got < len) {
			ssize_t r = read(op, out + got, len - got);
			if (r <= 0) ok = false; else got += r;
		}
		close(op);
		if (ok) {
			if (decrypt) memcpy(iv, next_iv, 16);
			else memcpy(iv, out + len - 16, 16);
		}
		return ok;
	}
};
#endif

}  // namespace

void sha256_ctx::init()
{
	static const uint32_t iv[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
	memcpy(h, iv, sizeof h);
	buflen = 0;
	total  = 0;
}

void sha256_ctx::update(const uint8_t *p, size_t n)
{
	total += n;
	while (n) {
		if (buflen == 0 && n >= 64) { sha256_block(h, p); p += 64; n -= 64; continue; }
		size_t take = 64 - buflen < n ? 64 - buflen : n;
		memcpy(buf + buflen, p, take);
		buflen += take; p += take; n -= take;
		if (buflen == 64) { sha256_block(h, buf); buflen = 0; }
	}
}

void sha256_ctx::final(uint8_t out[32])
{
	const uint64_t bits = total * 8;
	uint8_t pad = 0x80;
	update(&pad, 1);
	pad = 0;
	while (buflen != 56) update(&pad, 1);
	uint8_t l[8];
	for(int i=0; i<8; i++) l[i] = bits >> (56 - i * 8);
	update(l, 8);
	for(int i=0; i<8; i++) { out[i * 4] = h[i] >> 24; out[i * 4 + 1] = h[i] >> 16; out[i * 4 + 2] = h[i] >> 8; out[i * 4 + 3] = h[i]; }
}

void crypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
	uint8_t k[64] { };
	if (key_len > 64) { sha256_ctx c; c.init(); c.update(key, key_len); c.final(k); }
	else memcpy(k, key, key_len);
	uint8_t pad[64], inner[32];
	for(int i=0; i<64; i++) pad[i] = k[i] ^ 0x36;
	sha256_ctx c; c.init(); c.update(pad, 64); c.update(msg, msg_len); c.final(inner);
	for(int i=0; i<64; i++) pad[i] = k[i] ^ 0x5c;
	c.init(); c.update(pad, 64); c.update(inner, 32); c.final(out);
}

crypto_backend *crypto_create_software() { return new backend_software(); }

crypto_backend *crypto_create_native()
{
#ifdef CRYPTO_HAVE_AF_ALG
	auto *p = new backend_af_alg();
	if (p->usable()) return p;
	delete p;
#endif
	return nullptr;
}

// ---------------------------------------------------------------- the device

crypto::crypto(bus *const b): b(b)
{
	software = crypto_create_software();
	native   = crypto_create_native();
	stream.init();
	DOLOG(log_ss::LS_GENERIC, "crypto: native backend %s", native ? native->name() : "not available");
}

crypto::~crypto()
{
	delete software;
	delete native;
}

crypto_backend *crypto::pick(const int alg) const
{
	if (native && native->supports(alg)) return native;
	if (software && software->supports(alg)) return software;
	return nullptr;
}

uint16_t crypto::capabilities() const
{
	uint16_t rc = 0;
	for(int alg=0; alg<16; alg++)
		if (pick(alg)) rc |= 1 << alg;
	return rc;
}

int crypto::backend_id() const { return native ? native->id() : software ? software->id() : 0; }

void crypto::reset(const bool)
{
	csr = cmd = src_l = src_h = dst_l = dst_h = len = status = 0;
	aad_l = aad_h = aad_len = tag_l = tag_h = kptr_l = kptr_h = klen = 0;
	stream.init();
	memset(key, 0, sizeof key);
	memset(iv,  0, sizeof iv);
}

void crypto::show_state(console *const cnsl) const
{
	cnsl->put_string_lf(format("CRYPTO: CSR %06o CMD %06o SRC %02o%06o DST %02o%06o LEN %u STATUS %u backend %d caps %06o",
				csr, cmd, src_h & 63, src_l, dst_h & 63, dst_l, len, status, backend_id(), capabilities()));
}

void crypto::execute()
{
	csr &= ~(CRYPTO_CSR_DONE | CRYPTO_CSR_ERR);
	status = CRYPTO_ERR_NONE;

	const int      alg  = cmd & 0xff;
	const bool     dec  = cmd & CRYPTO_CMD_DECRYPT;
	const size_t   klen_aes = (cmd & CRYPTO_CMD_KEY256) ? 32 : 16;
	const uint32_t src  = ((src_h & 63) << 16) | src_l, dst = ((dst_h & 63) << 16) | dst_l;
	const uint32_t aadp = ((aad_h & 63) << 16) | aad_l, tagp = ((tag_h & 63) << 16) | tag_l, kp = ((kptr_h & 63) << 16) | kptr_l;
	const size_t   n    = len;
	crypto_backend *be  = pick(alg);
	const uint64_t mem  = b->get_memory_size();

	auto fits = [&](const uint32_t addr, const size_t cnt) { return uint64_t(addr) + cnt <= mem; };
	auto fetch = [&](const uint32_t addr, const size_t cnt) { std::vector<uint8_t> v(cnt); for(size_t i=0; i<cnt; i++) v[i] = b->read_unibus_byte(addr + i); return v; };
	auto store = [&](const uint32_t addr, const uint8_t *p, const size_t cnt) { for(size_t i=0; i<cnt; i++) b->write_unibus_byte(addr + i, p[i]); };

	if (!be) status = CRYPTO_ERR_ALGORITHM;
	else if (alg == CRYPTO_ALG_ECDSA) {
		// ECDSA: curve:1 0:1 hlen:2 rlen:2 (little endian), the public key point, hash (hlen), r (rlen), s (rlen); no output
		std::vector<uint8_t> in;
		if (!fits(src, n)) status = CRYPTO_ERR_ADDRESS;
		else {
			in = fetch(src, n);
			const size_t fl = n >= 6 ? pk_field_len(in[0]) : 0;
			const size_t hl = n >= 6 ? size_t(in[2]) | (size_t(in[3]) << 8) : 0, rl = n >= 6 ? size_t(in[4]) | (size_t(in[5]) << 8) : 0;
			if (n < 6 || !fl) status = CRYPTO_ERR_OPERAND;
			else if (hl > 128 || rl == 0 || rl > 80 || n != 6 + 1 + 2 * fl + hl + 2 * rl) status = CRYPTO_ERR_LENGTH;
			else {
				const uint8_t *q = &in[6], *h = q + 1 + 2 * fl, *r = h + hl, *sg = r + rl;
				const int rc = pk_ecdsa(in[0], q, h, hl, r, sg, rl);
				status = rc == PK_OK ? CRYPTO_ERR_NONE : rc == PK_INVALID ? CRYPTO_ERR_AUTH : CRYPTO_ERR_OPERAND;
			}
		}
	}
	else if (alg == CRYPTO_ALG_AES_CBC && (n % 16)) status = CRYPTO_ERR_LENGTH;
	else if (alg == CRYPTO_ALG_MODEXP || alg == CRYPTO_ALG_EC) {
		// one parameter block at SRC, the result at DST: MODEXP  nlen:2 elen:2 (little endian), n, e, b (nlen bytes each but e)
		//                                                  EC  curve:1 flags:1 (bit0: y * B too) xlen:2 ylen:2, A, [B], x, [y]
		size_t out_n = 0;
		std::vector<uint8_t> in;
		auto u16 = [&](const size_t o) { return size_t(in[o]) | (size_t(in[o + 1]) << 8); };
		if (!fits(src, n)) status = CRYPTO_ERR_ADDRESS;
		else {
			in = fetch(src, n);
			if (alg == CRYPTO_ALG_MODEXP) {
				const size_t nl = n >= 4 ? u16(0) : 0, el = n >= 4 ? u16(2) : 0;
				if (n < 4 || nl == 0 || nl > 512 || el > 512 || n != 4 + 2 * nl + el) status = CRYPTO_ERR_LENGTH;
				else out_n = nl;
			}
			else {
				const size_t fl = n >= 6 ? pk_field_len(in[0]) : 0;
				const bool   two = n >= 6 && (in[1] & 1);
				const size_t xl = n >= 6 ? u16(2) : 0, yl = n >= 6 ? u16(4) : 0, pl = 1 + 2 * fl;
				if (n < 6 || !fl) status = CRYPTO_ERR_OPERAND;
				else if (xl > 80 || yl > 80 || (!two && yl) || n != 6 + pl * (two ? 2 : 1) + xl + yl) status = CRYPTO_ERR_LENGTH;
				else out_n = pl;
			}
		}
		if (status == CRYPTO_ERR_NONE && !fits(dst, out_n)) status = CRYPTO_ERR_ADDRESS;
		if (status == CRYPTO_ERR_NONE) {
			std::vector<uint8_t> out(out_n);
			int rc;
			if (alg == CRYPTO_ALG_MODEXP) {
				const size_t nl = u16(0), el = u16(2);
				rc = pk_modexp(&in[4], nl, &in[4 + nl], el, &in[4 + nl + el], out.data());
			}
			else {
				const size_t pl = out_n, xl = u16(2), yl = u16(4);
				const bool   two = in[1] & 1;
				const uint8_t *a = &in[6], *bp = two ? a + pl : nullptr, *xs = a + pl * (two ? 2 : 1), *ys = xs + xl;
				rc = pk_ec(in[0], a, bp, xs, xl, ys, yl, out.data());
			}
			if (rc != PK_OK) status = CRYPTO_ERR_OPERAND;
			else store(dst, out.data(), out_n);
		}
	}
	else if (alg == CRYPTO_ALG_AES_CBC && (n % 16)) status = CRYPTO_ERR_LENGTH;
	else {
		const bool   aead   = alg == CRYPTO_ALG_AES_GCM || alg == CRYPTO_ALG_CHACHA20_POLY1305;
		const bool   digest = alg == CRYPTO_ALG_SHA256 || alg == CRYPTO_ALG_HMAC_SHA256 || (alg == CRYPTO_ALG_SHA256_STREAM && (cmd & CRYPTO_CMD_FINAL));
		const size_t out_n  = digest ? 32 : (alg == CRYPTO_ALG_SHA256_STREAM ? 0 : n);

		bool addr_ok = fits(src, n) && (out_n == 0 || fits(dst, out_n));
		if (aead) addr_ok = addr_ok && fits(aadp, aad_len) && fits(tagp, 16);
		if (alg == CRYPTO_ALG_HMAC_SHA256) addr_ok = addr_ok && fits(kp, klen);

		if (!addr_ok) status = CRYPTO_ERR_ADDRESS;
		else {
			std::vector<uint8_t> in = fetch(src, n), out(out_n);
			bool ok = true;

			switch(alg) {
				case CRYPTO_ALG_SHA256:
					ok = be->sha256(in.data(), n, out.data());
					break;
				case CRYPTO_ALG_AES_CBC:
					ok = be->aes_cbc(dec, key, klen_aes, iv, in.data(), out.data(), n);
					break;
				case CRYPTO_ALG_AES_CTR:
					ok = be->aes_ctr(key, klen_aes, iv, in.data(), out.data(), n);
					break;
				case CRYPTO_ALG_AES_GCM:
				case CRYPTO_ALG_CHACHA20_POLY1305: {
					std::vector<uint8_t> aad = fetch(aadp, aad_len);
					uint8_t tag[16];
					if (dec) { auto t = fetch(tagp, 16); memcpy(tag, t.data(), 16); }
					int rc = be->aead(alg, dec, key, alg == CRYPTO_ALG_AES_GCM ? klen_aes : 32, iv, aad.data(), aad_len, in.data(), out.data(), n, tag);
					if (rc == 1) { status = CRYPTO_ERR_AUTH; ok = true; }
					else if (rc != 0) ok = false;
					else if (!dec) store(tagp, tag, 16);
					break;
				}
				case CRYPTO_ALG_SHA256_STREAM:
					if (cmd & CRYPTO_CMD_INIT) stream.init();
					stream.update(in.data(), n);
					if (cmd & CRYPTO_CMD_FINAL) stream.final(out.data());
					break;
				case CRYPTO_ALG_HMAC_SHA256: {
					std::vector<uint8_t> k = fetch(kp, klen);
					crypto_hmac_sha256(k.data(), klen, in.data(), n, out.data());
					break;
				}
				default:
					status = CRYPTO_ERR_ALGORITHM; ok = false;
			}

			if (!ok && status == CRYPTO_ERR_NONE && be != software && software && (alg == CRYPTO_ALG_SHA256 || alg == CRYPTO_ALG_AES_CBC)) {  // native failed: fall back
				ok = alg == CRYPTO_ALG_SHA256 ? software->sha256(in.data(), n, out.data()) : software->aes_cbc(dec, key, klen_aes, iv, in.data(), out.data(), n);
			}
			if (!ok && status == CRYPTO_ERR_NONE) status = CRYPTO_ERR_BACKEND;
			if (ok && status == CRYPTO_ERR_NONE && out_n)
				store(dst, out.data(), out_n);
		}
	}

	csr |= CRYPTO_CSR_DONE;
	if (status) csr |= CRYPTO_CSR_ERR;
	if (csr & CRYPTO_CSR_IE)
		b->getCpu()->queue_interrupt(CRYPTO_IRQ_LEVEL, CRYPTO_VECTOR);
}

uint16_t crypto::read_word(const uint16_t addr)
{
	const int off = (addr - CRYPTO_BASE) & ~1;
	if (off >= CRYPTO_R_KEY && off < CRYPTO_R_KEY + 32) return key[off - CRYPTO_R_KEY] | (key[off - CRYPTO_R_KEY + 1] << 8);
	if (off >= CRYPTO_R_IV  && off < CRYPTO_R_IV  + 16) return iv [off - CRYPTO_R_IV ] | (iv [off - CRYPTO_R_IV  + 1] << 8);
	switch(off) {
		case CRYPTO_R_CSR:     return csr;
		case CRYPTO_R_CMD:     return cmd;
		case CRYPTO_R_SRCL:    return src_l;
		case CRYPTO_R_SRCH:    return src_h;
		case CRYPTO_R_DSTL:    return dst_l;
		case CRYPTO_R_DSTH:    return dst_h;
		case CRYPTO_R_LEN:     return len;
		case CRYPTO_R_STATUS:  return status;
		case CRYPTO_R_CAP:     return capabilities();
		case CRYPTO_R_BACKEND: return backend_id();
		case CRYPTO_R_ID:      return 0xC750;
		case CRYPTO_R_AADL:    return aad_l;
		case CRYPTO_R_AADH:    return aad_h;
		case CRYPTO_R_AADLEN:  return aad_len;
		case CRYPTO_R_TAGL:    return tag_l;
		case CRYPTO_R_TAGH:    return tag_h;
		case CRYPTO_R_KPTRL:   return kptr_l;
		case CRYPTO_R_KPTRH:   return kptr_h;
		case CRYPTO_R_KLEN:    return klen;
	}
	return 0;
}

uint8_t crypto::read_byte(const uint16_t addr)
{
	const uint16_t v = read_word(addr & ~1);
	return (addr & 1) ? v >> 8 : v & 0xff;
}

void crypto::write_word(const uint16_t addr, const uint16_t v)
{
	const int off = (addr - CRYPTO_BASE) & ~1;
	if (off >= CRYPTO_R_KEY && off < CRYPTO_R_KEY + 32) { key[off - CRYPTO_R_KEY] = v; key[off - CRYPTO_R_KEY + 1] = v >> 8; return; }
	if (off >= CRYPTO_R_IV  && off < CRYPTO_R_IV  + 16) { iv [off - CRYPTO_R_IV ] = v; iv [off - CRYPTO_R_IV  + 1] = v >> 8; return; }
	switch(off) {
		case CRYPTO_R_CSR: {
			const bool was_ie = csr & CRYPTO_CSR_IE;
			csr = (csr & ~CRYPTO_CSR_IE) | (v & CRYPTO_CSR_IE);
			if (!(v & CRYPTO_CSR_IE) && was_ie) b->getCpu()->unqueue_interrupt(CRYPTO_IRQ_LEVEL, CRYPTO_VECTOR);
			if (v & CRYPTO_CSR_GO) execute();
			break;
		}
		case CRYPTO_R_CMD:  cmd   = v; break;
		case CRYPTO_R_SRCL: src_l = v; break;
		case CRYPTO_R_SRCH: src_h = v; break;
		case CRYPTO_R_DSTL: dst_l = v; break;
		case CRYPTO_R_DSTH: dst_h = v; break;
		case CRYPTO_R_LEN:  len   = v; break;
		case CRYPTO_R_AADL:   aad_l = v; break;
		case CRYPTO_R_AADH:   aad_h = v; break;
		case CRYPTO_R_AADLEN: aad_len = v; break;
		case CRYPTO_R_TAGL:   tag_l = v; break;
		case CRYPTO_R_TAGH:   tag_h = v; break;
		case CRYPTO_R_KPTRL:  kptr_l = v; break;
		case CRYPTO_R_KPTRH:  kptr_h = v; break;
		case CRYPTO_R_KLEN:   klen = v; break;
	}
}

void crypto::write_byte(const uint16_t addr, const uint8_t v)
{
	uint16_t cur = read_word(addr & ~1);
	if (addr & 1) cur = (cur & 0x00ff) | (v << 8);
	else          cur = (cur & 0xff00) | v;
	// byte writes to the CSR GO bit would re-trigger: only act on the low byte
	write_word(addr & ~1, cur);
}

#endif
