// Crypto accelerator: a memory mapped Unibus peripheral in the floating CSR space.
// Compiled only when KEK_WITH_CRYPTO=1 (cmake -DKEK_CRYPTO=ON, the default; OFF to exclude).
#pragma once

#if defined(KEK_WITH_CRYPTO) && KEK_WITH_CRYPTO

#include <cstdint>
#include <string>

#include "device.h"
#include "gen.h"

class bus;

// Register block: 64 words at 0163000 (18-bit 763000), vector 0360, BR5.
#define CRYPTO_BASE     0163000
#define CRYPTO_END      (CRYPTO_BASE + 0200)
#define CRYPTO_VECTOR   0360
#define CRYPTO_IRQ_LEVEL 5

// offsets (bytes) from CRYPTO_BASE
#define CRYPTO_R_CSR    000  // bit0 GO (write 1), bit6 IE, bit7 DONE (ro), bit15 ERR (ro)
#define CRYPTO_R_CMD    002  // bits0-7 algorithm, bit8 decrypt, bit9 256 bit key
#define CRYPTO_R_SRCL   004  // source physical (unibus) address, low 16 bits
#define CRYPTO_R_SRCH   006  // bits 0-5: bits 16-21
#define CRYPTO_R_DSTL   010
#define CRYPTO_R_DSTH   012
#define CRYPTO_R_LEN    014  // bytes
#define CRYPTO_R_STATUS 016  // error code of last operation (ro)
#define CRYPTO_R_CAP    020  // bitmask of supported algorithms: bit n = algorithm n (ro)
#define CRYPTO_R_BACKEND 022 // 0 none, 1 software, 2 linux AF_ALG (ro)
#define CRYPTO_R_ID     024  // 0xC750, constant (ro)
#define CRYPTO_R_AADL   026  // AEAD: additional authenticated data, physical address low
#define CRYPTO_R_AADH   030  //       high (bits 0-5)
#define CRYPTO_R_AADLEN 032  //       length in bytes
#define CRYPTO_R_TAGL   034  // AEAD: 16 byte tag, physical address low (written on encrypt, read+verified on decrypt)
#define CRYPTO_R_TAGH   036  //       high (bits 0-5)
#define CRYPTO_R_KEY    040  // 16 words = 32 bytes
#define CRYPTO_R_IV     0100 // 8 words = 16 bytes
#define CRYPTO_R_KPTRL  0120 // HMAC key in memory: physical address low
#define CRYPTO_R_KPTRH  0122 //                      high (bits 0-5)
#define CRYPTO_R_KLEN   0124 //                      length in bytes

#define CRYPTO_ALG_SHA256  1  // digest (32 bytes) written to DST
#define CRYPTO_ALG_AES_CBC 2  // length must be a multiple of 16, IV is updated
#define CRYPTO_ALG_AES_CTR 3  // IV window = 16 byte counter block (128 bit big endian increment), updated
#define CRYPTO_ALG_AES_GCM 4  // AEAD, 12 byte nonce at start of IV window
#define CRYPTO_ALG_CHACHA20_POLY1305 5  // AEAD (RFC 8439), 32 byte key, 12 byte nonce at start of IV window
#define CRYPTO_ALG_SHA256_STREAM 6  // incremental SHA-256, see CRYPTO_CMD_INIT / CRYPTO_CMD_FINAL
#define CRYPTO_ALG_HMAC_SHA256   7  // one-shot, key from KPTR/KLEN
#define CRYPTO_ALG_MODEXP        8  // big number b ^ e mod n, a parameter block at SRC (see CRYPTO-ACCEL.md)
#define CRYPTO_ALG_EC            9  // elliptic curve x * A + y * B on P-256/384/521, a parameter block at SRC
#define CRYPTO_ALG_ECDSA        10  // ECDSA signature check on P-256/384/521, a parameter block at SRC; a bad signature is status 5

#define CRYPTO_CMD_DECRYPT 0x100
#define CRYPTO_CMD_KEY256  0x200
#define CRYPTO_CMD_INIT    0x400  // SHA256_STREAM: reset the hash state before this update
#define CRYPTO_CMD_FINAL   0x800  // SHA256_STREAM: after this update write the 32 byte digest to DST

#define CRYPTO_CSR_GO   0x0001
#define CRYPTO_CSR_IE   0x0040
#define CRYPTO_CSR_DONE 0x0080
#define CRYPTO_CSR_ERR  0x8000

#define CRYPTO_ERR_NONE      0
#define CRYPTO_ERR_ALGORITHM 1
#define CRYPTO_ERR_LENGTH    2
#define CRYPTO_ERR_ADDRESS   3
#define CRYPTO_ERR_BACKEND   4
#define CRYPTO_ERR_AUTH      5  // AEAD tag mismatch, nothing written to DST
#define CRYPTO_ERR_OPERAND   6  // MODEXP/EC: a bad operand (even modulus, base >= modulus, point not on the curve, unknown curve, result at infinity)

// incremental SHA-256
struct sha256_ctx {
	uint32_t h[8];
	uint8_t  buf[64];
	uint32_t buflen;
	uint64_t total;
	void init();
	void update(const uint8_t *p, size_t n);
	void final(uint8_t out[32]);
};
void crypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);

// a backend implements the algorithms; first one that supports an algorithm wins
class crypto_backend {
public:
	virtual ~crypto_backend() { }
	virtual const char *name() const = 0;
	virtual int         id() const = 0;
	virtual bool        supports(const int alg) const = 0;
	virtual bool        sha256(const uint8_t *in, size_t len, uint8_t out[32]) = 0;
	// in-place capable; iv is updated
	virtual bool        aes_ctr(const uint8_t *key, size_t key_len, uint8_t ctr[16], const uint8_t *in, uint8_t *out, size_t len) { (void)key; (void)key_len; (void)ctr; (void)in; (void)out; (void)len; return false; }
	// AES-GCM / ChaCha20-Poly1305. returns 0 ok, 1 authentication failure (decrypt), -1 failure
	virtual int         aead(const int alg, const bool decrypt, const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16]) { (void)alg; (void)decrypt; (void)key; (void)key_len; (void)nonce; (void)aad; (void)aad_len; (void)in; (void)out; (void)len; (void)tag; return -1; }
	virtual bool        aes_cbc(const bool decrypt, const uint8_t *key, size_t key_len, uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t len) = 0;
};

crypto_backend *crypto_create_software();
crypto_backend *crypto_create_native();  // nullptr when unavailable on this host/board

class crypto: public device
{
private:
	bus            *const b       { nullptr };
	crypto_backend *software      { nullptr };
	crypto_backend *native        { nullptr };
	uint16_t        csr           { 0 };
	uint16_t        cmd           { 0 };
	uint16_t        src_l         { 0 }, src_h { 0 }, dst_l { 0 }, dst_h { 0 };
	uint16_t        len           { 0 };
	uint16_t        aad_l { 0 }, aad_h { 0 }, aad_len { 0 }, tag_l { 0 }, tag_h { 0 };
	uint16_t        kptr_l { 0 }, kptr_h { 0 }, klen { 0 };
	sha256_ctx      stream        { };
	uint16_t        status        { 0 };
	uint8_t         key[32]       { };
	uint8_t         iv[16]        { };

	crypto_backend *pick(const int alg) const;
	uint16_t        capabilities() const;
	int             backend_id() const;
	void            execute();

public:
	crypto(bus *const b);
	virtual ~crypto();

	void reset(const bool hard) override;
	void show_state(console *const cnsl) const override;

	uint8_t  read_byte(const uint16_t addr) override;
	uint16_t read_word(const uint16_t addr) override;
	void     write_byte(const uint16_t addr, const uint8_t  v) override;
	void     write_word(const uint16_t addr, const uint16_t v) override;
};

#endif
