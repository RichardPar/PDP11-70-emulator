# PDP-11 crypto accelerator (kek) — programmer's spec

A memory-mapped Unibus peripheral in the floating CSR space. It hashes and encrypts/decrypts buffers in
physical memory by DMA. Present only in kek builds with `KEK_WITH_CRYPTO=1` (cmake `-DKEK_CRYPTO=ON`, default).
All numbers are **octal** unless written 0x. All registers are 16-bit; use word accesses at even addresses.

## 1. Detecting the device

* Base address `0163000` (18-bit `763000`), 64 words, up to `0163177`. Vector `0360`, priority BR5 (level 5).
* A kernel-mode program must run with the MMU off, or map the I/O page, so that `0163000` reaches the I/O page.
* If the device is not fitted, any access to the block gets a nonexistent-I/O **trap through vector 04**.
  So probe with a temporary vector-4 handler, then read the ID register:

| Offset | Name | Access | Meaning |
|---|---|---|---|
| 024 | ID | ro | constant `0xC750` = `0143520` |

```
        MOV     @#4,R3                  ; save vector 4 (PC and PSW)
        MOV     @#6,R4
        MOV     SP,R5                   ; remember SP: the trap pushes PSW/PC
        MOV     #ABSENT,@#4
        CLR     @#6
        MOV     @#163024,R0             ; traps to ABSENT if nothing is there
        MOV     R3,@#4
        MOV     R4,@#6
        CMP     #143520,R0
        BNE     NOTOURS                 ; something else lives there
        ; ... device present
ABSENT: MOV     R5,SP                   ; discard trap frame
        MOV     R3,@#4
        MOV     R4,@#6
        ; ... device absent
```

After detecting, discover features:

| Offset | Name | Access | Meaning |
|---|---|---|---|
| 020 | CAP | ro | bit *n* set = algorithm number *n* supported. Currently `3776` (octal): bits 1-10 = algorithms 1-10 below |
| 022 | BACKEND | ro | 0 none, 1 software, 2 Linux AF_ALG (host kernel / SoC crypto engine). Informational only; results are identical |

Always check the CAP bit for the algorithm you want; do not assume.

## 2. Register map (offsets from 0163000)

| Off | Name | R/W | Description |
|---|---|---|---|
| 000 | CSR | rw | bit0 GO (write 1 to start, reads 0), bit6 IE (interrupt enable), bit7 DONE (ro), bit15 ERR (ro). Other bits ignored |
| 002 | CMD | rw | bits0-7 algorithm number, bit8 DECRYPT (`0400`), bit9 KEY256 (`1000`; AES: 32-byte key, else 16-byte), bit10 INIT (`2000`) and bit11 FINAL (`4000`) for alg 6 |
| 004 | SRCL | rw | source physical address bits 0-15 |
| 006 | SRCH | rw | source physical address bits 16-21 (bits 0-5 used) |
| 010 | DSTL | rw | destination physical address bits 0-15 |
| 012 | DSTH | rw | destination physical address bits 16-21 |
| 014 | LEN | rw | input length in **bytes** (0-65535) |
| 016 | STATUS | ro | error code of the last operation (0 = ok) |
| 020 | CAP | ro | see above |
| 022 | BACKEND | ro | see above |
| 024 | ID | ro | 0xC750 |
| 040–076 | KEY | rw | 32-byte key window (16 words). Byte *i* of the key = byte at offset 040+*i* (i.e. little-endian words, as a normal byte array in memory). 128-bit key uses the first 16 bytes |
| 100–116 | IV | rw | 16-byte IV/counter/nonce window (8 words), same byte order. AEAD nonce = first 12 bytes |
| 026 | AADL | rw | AEAD: additional authenticated data, physical address bits 0-15 |
| 030 | AADH | rw | AEAD: AAD address bits 16-21 |
| 032 | AADLEN | rw | AEAD: AAD length in bytes (may be 0) |
| 034 | TAGL | rw | AEAD: 16-byte tag, physical address bits 0-15 (written on encrypt, read and verified on decrypt) |
| 036 | TAGH | rw | AEAD: tag address bits 16-21 |
| 120 | KPTRL | rw | HMAC: key in memory, physical address bits 0-15 |
| 122 | KPTRH | rw | HMAC: key address bits 16-21 |
| 124 | KLEN | rw | HMAC: key length in bytes (any length; > 64 is hashed per RFC 2104) |

Reset (bus reset / hard reset) clears all registers including key and IV.

**Addresses are physical memory addresses** (22-bit: HIGH:LOW), not PDP-11 virtual addresses and not run
through the UNIBUS map. With the MMU off in the low 64 KB, virtual = physical. Under an OS with memory
management the driver must supply the physical address. Source and destination may be the same buffer (in place).

## 3. Algorithms

| # | Name | Input | Output |
|---|---|---|---|
| 1 | SHA-256 | LEN bytes at SRC (any length, incl. 0) | 32-byte digest at DST (big-endian byte order, as in FIPS 180-4) |
| 2 | AES-CBC | LEN bytes at SRC, LEN must be a multiple of 16, no padding (caller pads) | LEN bytes at DST |
| 3 | AES-CTR | LEN bytes at SRC (any length) | LEN bytes at DST (same operation to encrypt and decrypt) |
| 4 | AES-GCM | LEN bytes at SRC, AAD, nonce | LEN bytes at DST + 16-byte tag (see below) |
| 5 | ChaCha20-Poly1305 | LEN bytes at SRC, AAD, nonce (RFC 8439) | LEN bytes at DST + 16-byte tag |
| 6 | SHA-256 stream | LEN bytes at SRC (may be 0) | digest at DST when FINAL |
| 7 | HMAC-SHA256 | message LEN bytes at SRC, key at KPTR/KLEN | 32-byte MAC at DST |

AES-CBC details: key from KEY window (16 bytes, or 32 if CMD bit9), IV from IV window. CMD bit8 = 1 decrypts.
**After the operation the IV register holds the chaining value** (last ciphertext block), so consecutive
operations on consecutive chunks continue the same CBC stream without reloading the IV.

AES-CTR: IV window is the 16-byte initial counter block; it is incremented as a 128-bit big-endian number per 16-byte block and
left updated. For chunked use give chunks that are multiples of 16 bytes (a partial last block discards the rest of its keystream).

AES-GCM (alg 4: CMD `4` encrypt, `404` decrypt, AES-256 `1004` / `1404`) and ChaCha20-Poly1305 (alg 5: CMD `5` / `405`; key is always 32 bytes in the KEY window, KEY256 ignored):
* Key: KEY window. Nonce: **12 bytes at the start of the IV window**. AAD: AADL/AADH/AADLEN. Data: SRC/LEN in, DST out (SRC=DST allowed).
* Encrypt (DECRYPT=0): DST receives the ciphertext and the 16-byte tag is **written** to TAGL/TAGH.
* Decrypt (DECRYPT=1, CMD bit8): SRC is ciphertext and the 16-byte tag at TAGL/TAGH is the expected tag. The tag is checked
  (constant time) before anything is decrypted; on mismatch ERR is set, STATUS=5 and **DST is not written**.
* GCM matches NIST SP 800-38D with a 96-bit IV; ChaCha20-Poly1305 matches RFC 8439 (this is also the TLS 1.2/1.3 construction;
  for TLS XOR the sequence number into the nonce in software as usual, one device call per record).

SHA-256 stream (alg 6): one hash context lives inside the device. CMD bit10 INIT resets it first; every call absorbs LEN bytes;
bit11 FINAL finishes the hash and writes the 32-byte digest to DST (output only with FINAL; DST is ignored otherwise). INIT|FINAL
hashes one buffer. Only one stream exists: do not interleave two hashes (code in ISRs must not use it while the main program is
mid-hash). Because every call costs several register accesses, software SHA-256 is faster for inputs below roughly 100-200 bytes.

HMAC-SHA256 (alg 7): key from memory at KPTR (KLEN bytes), message at SRC/LEN, MAC to DST. One-shot; does not touch the stream
context. Use it for TLS 1.2 PRF/HKDF steps.

### Public key operations (algorithms 8, 9, 10)

These take one **parameter block** in memory (SRC, LEN = its length) and, for 8 and 9, write the result at DST. Numbers are big endian
byte strings; the 16-bit lengths in the block header are little endian, as the PDP-11 stores them. Curves are 23 = P-256, 24 = P-384,
25 = P-521 (the TLS numbers), a field element is 32, 48 or 66 bytes, a point is `04 || X || Y`. They are plain portable C++
(`crypto_pk.cpp`), **not constant time**: fine for the host being trusted, but a process on it that could time the device could learn a scalar.

| # | Parameter block | Result |
|---|---|---|
| 8 MODEXP | `nlen:2 elen:2`, n (nlen bytes, odd, at most 512), e (elen, at most 512), b (nlen bytes, below n) | b ^ e mod n, nlen bytes at DST. RSA public operations, signature checks |
| 9 EC | `curve:1 flags:1 xlen:2 ylen:2`, A, [B if flags bit0], x, [y] (scalars at most 80 bytes) | x * A (+ y * B) at DST, 1 + 2 * fieldlen bytes. ECDHE, and the multiplications of ECDSA. Points are checked to be on the curve |
| 10 ECDSA | `curve:1 0:1 hlen:2 rlen:2`, public key point Q, hash (hlen, any length: cut to the order's size), r (rlen), s (rlen) | none; status 0 if the signature verifies, 5 if not, 6 for a key that is not on the curve. The whole check is done here (the inverse of s, u1 * G + u2 * Q, the comparison) |

Checked against python's `pow` and `cryptography` (P-256/384/521, SHA-256/384/512, tampered hashes, signatures and keys refused).
On the PDP-11 side, pdp11_os uses them from `tlsd` (a TLS 1.2 handshake with an ECDSA certificate went from several minutes to two seconds).

## 4. Operation sequence

1. Load KEY and IV/nonce (AES, ChaCha), AAD and TAG registers (AEAD), then SRCL/SRCH, DSTL/DSTH, LEN, CMD.
2. Write CSR with GO (optionally with IE): e.g. `1` (poll) or `101` (interrupt).
3. The device does the whole operation by DMA. In kek it completes before the CSR write instruction ends, but
   software must not rely on that: wait for DONE (CSR bit7) or the interrupt.
4. Read CSR: ERR (bit15, `100000`) set means failure; STATUS (016) gives the code. Output buffer is only valid when ERR=0.
5. DONE and ERR are cleared by the next GO. Writing IE=0 cancels a pending interrupt.

Interrupt: if IE was set at completion, vector `0360` (PSW from `0362`), level 5, is raised. The ISR need not clear anything;
clear IE or start the next op.

Error codes (STATUS): 0 ok, 1 unsupported algorithm, 2 bad length (AES not multiple of 16), 3 address outside installed RAM,
4 backend failure, 5 AEAD authentication failure (decrypt: tag mismatch, output not written) or, for algorithm 10, a signature that does not verify,
6 bad operand (algorithms 8-10: an even modulus, a base not below it, a point not on the curve, an unknown curve, a result at infinity).

## 5. Example (MACRO-11, MMU off, polled): SHA-256 of a buffer

```
CRY     =       163000
CSR     =       CRY+0
CMD     =       CRY+2
SRCL    =       CRY+4
SRCH    =       CRY+6
DSTL    =       CRY+10
DSTH    =       CRY+12
LEN     =       CRY+14
STATUS  =       CRY+16

        MOV     #MSG,@#SRCL
        CLR     @#SRCH
        MOV     #DIGEST,@#DSTL
        CLR     @#DSTH
        MOV     #3,@#LEN                ; "abc"
        MOV     #1,@#CMD                ; SHA-256
        MOV     #1,@#CSR                ; GO
1$:     BIT     #200,@#CSR              ; DONE?
        BEQ     1$
        TST     @#CSR                   ; ERR is bit 15 -> N flag
        BMI     FAIL
        ; DIGEST now holds 32 bytes

MSG:    .ASCII  /abc/
        .EVEN
DIGEST: .BLKB   40
```

AES-128-CBC encrypt of 32 bytes (CMD values: 2 encrypt, 402 decrypt; AES-256: 1002 / 1402):

```
        MOV     #KEYBUF,R0
        MOV     #CRY+40,R1
        MOV     #10,R2                  ; 16-byte key = 8 words (AES-256: 16 words = #20)
1$:     MOV     (R0)+,(R1)+
        SOB     R2,1$
        MOV     #IVBUF,R0
        MOV     #CRY+100,R1
        MOV     #10,R2                  ; 16-byte IV = 8 words
2$:     MOV     (R0)+,(R1)+
        SOB     R2,2$
        MOV     #PLAIN,@#SRCL
        CLR     @#SRCH
        MOV     #CIPHER,@#DSTL
        CLR     @#DSTH
        MOV     #40,@#LEN               ; 32 bytes (octal 40), multiple of 16
        MOV     #2,@#CMD                ; AES-CBC, encrypt, 128-bit key
        MOV     #1,@#CSR
3$:     BIT     #200,@#CSR
        BEQ     3$
        TST     @#CSR
        BMI     FAIL
```

## 6. Test vectors (FIPS) to validate a driver

* SHA-256("abc") = `ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad`
* AES-128-CBC, key `000102030405060708090a0b0c0d0e0f`, IV all zero, plaintext `00112233445566778899aabbccddeeff`
  -> ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a`
* AES-256-CBC, key `000102...1e1f` (32 bytes), IV zero, same plaintext -> `8ea2b7ca516745bfeafc49904b496089`
* AES-128-CTR (NIST SP 800-38A F.5.1): key `2b7e151628aed2a6abf7158809cf4f3c`, counter block `f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`,
  plaintext `6bc1bee22e409f96e93d7e117393172a` -> `874d6191b620e3261bef6864990db6ce`
* AES-128-GCM (NIST test case 2): key all zero, nonce 12 zero bytes, no AAD, plaintext 16 zero bytes ->
  ciphertext `0388dace60b6a392f328c2b971b2fe78`, tag `ab6e47d42cec13bdf53a67b21257bddf`.
  Test case 1 (empty plaintext, empty AAD): tag `58e2fccefa7e3061367f1d57a4e7455a`
* ChaCha20-Poly1305: RFC 8439 section 2.8.2 (key `80..9f`, nonce `070000004041424344454647`, AAD `50515253c0c1c2c3c4c5c6c7`);
  expected tag `1ae10b594f09e26a7e902ecbd0600691`
* HMAC-SHA256 (RFC 4231 case 2): key `"Jefe"`, message `"what do ya want for nothing?"` ->
  `5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843`
* SHA-256 stream: "The quick brown fox jumps over the lazy dog" in any chunking ->
  `d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592`
