#include <cstring>
#include <vector>

#include "crypto_pk.h"

namespace {

typedef std::vector<uint32_t> limbs;

// arithmetic modulo an odd n, in Montgomery form where it matters
class mont {
	size_t   k { 0 };
	limbs    n;
	uint32_t n0 { 0 };  // -1 / n[0] mod 2^32
	limbs    r2;
	mutable limbs t;

	bool ge_n(const uint32_t *a, uint32_t top) const {
		if (top) return true;
		for(size_t i=k; i-->0;) {
			if (a[i] != n[i]) return a[i] > n[i];
		}
		return true;
	}
	void sub_n(uint32_t *a) const {
		int64_t borrow = 0;
		for(size_t i=0; i<k; i++) {
			int64_t v = int64_t(a[i]) - n[i] - borrow;
			a[i] = uint32_t(v);
			borrow = v < 0;
		}
	}

public:
	size_t size() const { return k; }
	const limbs & modulus() const { return n; }

	limbs from_bytes(const uint8_t *p, size_t len) const {
		limbs r(k, 0);
		for(size_t i=0; i<len; i++) {  // byte i from the end
			size_t pos = len - 1 - i;
			if (pos / 4 < k) r[pos / 4] |= uint32_t(p[i]) << (8 * (pos % 4));
			else if (p[i]) { r.assign(k, ~0u); break; }  // too big: certainly not below n
		}
		return r;
	}
	void to_bytes(const limbs &a, uint8_t *p, size_t len) const {
		for(size_t i=0; i<len; i++) {
			size_t pos = len - 1 - i;
			p[i] = pos / 4 < k ? a[pos / 4] >> (8 * (pos % 4)) : 0;
		}
	}
	bool below(const limbs &a) const {  // a < n
		for(size_t i=k; i-->0;) if (a[i] != n[i]) return a[i] < n[i];
		return false;
	}
	bool is_zero(const limbs &a) const { for(auto v : a) if (v) return false; return true; }

	bool init(const uint8_t *nb, size_t nlen) {
		size_t sz = 0;
		while(sz < nlen && nb[sz] == 0) sz++;
		nb += sz; nlen -= sz;
		if (nlen == 0 || !(nb[nlen - 1] & 1) || (nlen == 1 && nb[0] == 1)) return false;
		k = (nlen + 3) / 4;
		n.assign(k, 0);
		for(size_t i=0; i<nlen; i++) { size_t pos = nlen - 1 - i; n[pos / 4] |= uint32_t(nb[i]) << (8 * (pos % 4)); }
		uint32_t inv = n[0];
		for(int i=0; i<5; i++) inv *= 2 - n[0] * inv;
		n0 = 0 - inv;
		// R^2 mod n by doubling 1, 64 * k times
		r2.assign(k, 0); r2[0] = 1;
		if (!below(r2)) return false;
		for(size_t i=0; i<64 * k; i++) r2 = add(r2, r2);
		return true;
	}

	limbs add(const limbs &a, const limbs &b) const {
		limbs r(k);
		uint64_t c = 0;
		for(size_t i=0; i<k; i++) { c += uint64_t(a[i]) + b[i]; r[i] = uint32_t(c); c >>= 32; }
		if (ge_n(r.data(), uint32_t(c))) sub_n(r.data());
		return r;
	}
	limbs sub(const limbs &a, const limbs &b) const {
		limbs r(k);
		int64_t borrow = 0;
		for(size_t i=0; i<k; i++) { int64_t v = int64_t(a[i]) - b[i] - borrow; r[i] = uint32_t(v); borrow = v < 0; }
		if (borrow) {
			uint64_t c = 0;
			for(size_t i=0; i<k; i++) { c += uint64_t(r[i]) + n[i]; r[i] = uint32_t(c); c >>= 32; }
		}
		return r;
	}
	// a * b / R mod n
	limbs mul(const limbs &a, const limbs &b) const {
		t.assign(k + 2, 0);
		for(size_t i=0; i<k; i++) {
			uint64_t c = 0;
			for(size_t j=0; j<k; j++) { c += uint64_t(t[j]) + uint64_t(a[j]) * b[i]; t[j] = uint32_t(c); c >>= 32; }
			c += t[k]; t[k] = uint32_t(c); t[k + 1] = uint32_t(c >> 32);
			uint32_t m = t[0] * n0;
			c = (uint64_t(t[0]) + uint64_t(m) * n[0]) >> 32;
			for(size_t j=1; j<k; j++) { c += uint64_t(t[j]) + uint64_t(m) * n[j]; t[j - 1] = uint32_t(c); c >>= 32; }
			c += t[k]; t[k - 1] = uint32_t(c);
			t[k] = t[k + 1] + uint32_t(c >> 32);
		}
		limbs r(t.begin(), t.begin() + k);
		if (ge_n(r.data(), t[k])) sub_n(r.data());
		return r;
	}
	limbs to_mont(const limbs &a) const { return mul(a, r2); }
	limbs from_mont(const limbs &a) const { limbs one(k, 0); one[0] = 1; return mul(a, one); }
	limbs one_mont() const { limbs one(k, 0); one[0] = 1; return to_mont(one); }
	// a ^ e, a and the result in Montgomery form, e big endian bytes
	limbs pow(const limbs &a, const uint8_t *e, size_t elen) const {
		limbs r = one_mont();
		for(size_t i=0; i<elen; i++)
			for(int bit=7; bit>=0; bit--) {
				r = mul(r, r);
				if ((e[i] >> bit) & 1) r = mul(r, a);
			}
		return r;
	}
};

struct curve {
	int         id;
	size_t      fl;
	const char *p, *b, *g, *n;  // field, curve b, generator (uncompressed point), order
};

const curve curves[] = {
	{ PK_CURVE_P256, 32, "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
	                     "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
	                     "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
	                     "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551" },
	{ PK_CURVE_P384, 48, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
	                     "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
	                     "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
	                     "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973" },
	{ PK_CURVE_P521, 66, "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	                     "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
	                     "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
	                     "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409" }
};

const curve *find_curve(int id) { for(auto &c : curves) if (c.id == id) return &c; return nullptr; }

std::vector<uint8_t> unhex(const char *s) {
	std::vector<uint8_t> v;
	auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
	for(; s[0] && s[1]; s += 2) v.push_back(nib(s[0]) << 4 | nib(s[1]));
	return v;
}

// Jacobian point, coordinates in Montgomery form; a = -3
struct jpoint {
	limbs x, y, z;
	bool  inf { true };
};

class ec {
	const mont &f;
public:
	ec(const mont &f) : f(f) { }

	jpoint dbl(const jpoint &p) const {
		if (p.inf) return p;
		limbs delta = f.mul(p.z, p.z), gamma = f.mul(p.y, p.y), beta = f.mul(p.x, gamma);
		limbs alpha = f.mul(f.sub(p.x, delta), f.add(p.x, delta));
		alpha = f.add(f.add(alpha, alpha), alpha);
		limbs b2 = f.add(beta, beta), b4 = f.add(b2, b2), b8 = f.add(b4, b4);
		jpoint r; r.inf = false;
		r.x = f.sub(f.mul(alpha, alpha), b8);
		limbs yz = f.add(p.y, p.z);
		r.z = f.sub(f.sub(f.mul(yz, yz), gamma), delta);
		limbs g2 = f.mul(gamma, gamma), g4 = f.add(g2, g2), g8 = f.add(g4, g4); g8 = f.add(g8, g8);
		r.y = f.sub(f.mul(alpha, f.sub(b4, r.x)), g8);
		return r;
	}

	jpoint add(const jpoint &p, const jpoint &q) const {
		if (p.inf) return q;
		if (q.inf) return p;
		limbs z1z1 = f.mul(p.z, p.z), z2z2 = f.mul(q.z, q.z);
		limbs u1 = f.mul(p.x, z2z2), u2 = f.mul(q.x, z1z1);
		limbs s1 = f.mul(f.mul(p.y, q.z), z2z2), s2 = f.mul(f.mul(q.y, p.z), z1z1);
		limbs h = f.sub(u2, u1);
		if (f.is_zero(h)) {
			if (s1 == s2) return dbl(p);
			return jpoint();  // P + -P
		}
		limbs h2 = f.add(h, h), i = f.mul(h2, h2), j = f.mul(h, i);
		limbs r = f.sub(s2, s1); r = f.add(r, r);
		limbs v = f.mul(u1, i);
		jpoint o; o.inf = false;
		o.x = f.sub(f.sub(f.mul(r, r), j), f.add(v, v));
		limbs s1j = f.mul(s1, j);
		o.y = f.sub(f.mul(r, f.sub(v, o.x)), f.add(s1j, s1j));
		limbs zz = f.add(p.z, q.z);
		o.z = f.mul(f.sub(f.sub(f.mul(zz, zz), z1z1), z2z2), h);
		return o;
	}
};

}  // namespace

size_t pk_field_len(int c)
{
	const curve *cv = find_curve(c);
	return cv ? cv->fl : 0;
}

int pk_modexp(const uint8_t *nb, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *b, uint8_t *out)
{
	mont m;
	if (!m.init(nb, nlen)) return PK_BAD;
	limbs base = m.from_bytes(b, nlen);
	if (!m.below(base)) return PK_BAD;
	limbs r = m.from_mont(m.pow(m.to_mont(base), e, elen));
	m.to_bytes(r, out, nlen);
	return PK_OK;
}

int pk_ec(int c, const uint8_t *A, const uint8_t *B, const uint8_t *x, size_t xlen, const uint8_t *y, size_t ylen, uint8_t *out)
{
	const curve *cv = find_curve(c);
	if (!cv) return PK_BAD;
	const size_t fl = cv->fl;
	mont f;
	std::vector<uint8_t> pb = unhex(cv->p), bb = unhex(cv->b);
	if (!f.init(pb.data(), pb.size())) return PK_BAD;
	const limbs bcoef = f.to_mont(f.from_bytes(bb.data(), bb.size()));
	const limbs three = f.to_mont(f.from_bytes(std::vector<uint8_t>{ 3 }.data(), 1));

	// a point from its bytes, checked to be on the curve
	auto point = [&](const uint8_t *p, jpoint &j) {
		if (p[0] != 4) return false;
		limbs px = f.from_bytes(p + 1, fl), py = f.from_bytes(p + 1 + fl, fl);
		if (!f.below(px) || !f.below(py)) return false;
		j.x = f.to_mont(px); j.y = f.to_mont(py); j.z = f.one_mont(); j.inf = false;
		limbs rhs = f.add(f.sub(f.mul(f.mul(j.x, j.x), j.x), f.mul(three, j.x)), bcoef);
		return f.mul(j.y, j.y) == rhs;
	};

	jpoint pa, pb2;
	if (!point(A, pa)) return PK_BAD;
	if (B && !point(B, pb2)) return PK_BAD;

	ec e(f);
	jpoint sum = B ? e.add(pa, pb2) : jpoint();
	const size_t nbits = 8 * (xlen > (B ? ylen : 0) ? xlen : (B ? ylen : 0));
	auto bit = [](const uint8_t *s, size_t len, size_t i) { return i < 8 * len ? (s[len - 1 - i / 8] >> (i % 8)) & 1 : 0; };  // bit i from the bottom
	jpoint r;
	for(size_t i=nbits; i-->0;) {
		r = e.dbl(r);
		const int bx = bit(x, xlen, i), by = B ? bit(y, ylen, i) : 0;
		if (bx && by) r = e.add(r, sum);
		else if (bx)  r = e.add(r, pa);
		else if (by)  r = e.add(r, pb2);
	}
	if (r.inf) return PK_INFINITY;

	// affine: p - 2 is the exponent for the inverse
	std::vector<uint8_t> exp = pb; 
	{ int i = int(exp.size()) - 1; int borrow = 2; for(; i>=0 && borrow; i--) { int v = exp[i] - borrow; exp[i] = uint8_t(v); borrow = v < 0 ? 1 : 0; } }
	limbs zi = f.pow(r.z, exp.data(), exp.size());
	limbs zi2 = f.mul(zi, zi), zi3 = f.mul(zi2, zi);
	limbs ax = f.from_mont(f.mul(r.x, zi2)), ay = f.from_mont(f.mul(r.y, zi3));
	out[0] = 4;
	f.to_bytes(ax, out + 1, fl);
	f.to_bytes(ay, out + 1 + fl, fl);
	return PK_OK;
}

int pk_ecdsa(int c, const uint8_t *Q, const uint8_t *hash, size_t hlen, const uint8_t *r, const uint8_t *s, size_t rlen)
{
	const curve *cv = find_curve(c);
	if (!cv || rlen == 0 || rlen > 80) return PK_BAD;
	const size_t fl = cv->fl;
	const std::vector<uint8_t> nb = unhex(cv->n), gb = unhex(cv->g);
	mont mn;
	if (!mn.init(nb.data(), nb.size())) return PK_BAD;

	limbs rl = mn.from_bytes(r, rlen), sl = mn.from_bytes(s, rlen);
	if (mn.is_zero(rl) || mn.is_zero(sl) || !mn.below(rl) || !mn.below(sl)) return PK_INVALID;

	// w = 1 / s mod n, by n - 2 (n is prime), in Montgomery form
	std::vector<uint8_t> e2 = nb;
	{ int i = int(e2.size()) - 1; int borrow = 2; for(; i>=0 && borrow; i--) { int v = e2[i] - borrow; e2[i] = uint8_t(v); borrow = v < 0 ? 1 : 0; } }
	const limbs w = mn.pow(mn.to_mont(sl), e2.data(), e2.size());

	// the hash as an integer of at most as many bits as n has, then below n
	size_t nbits = 8 * nb.size();
	for(int b=7; b>=0 && !((nb[0] >> b) & 1); b--) nbits--;
	std::vector<uint8_t> h(hash, hash + hlen);
	if (8 * hlen > nbits) {
		const size_t drop = 8 * hlen - nbits, bytes = drop / 8, bits = drop % 8;
		h.resize(hlen - bytes);
		for(size_t i=h.size(); i-->0;)
			h[i] = uint8_t((h[i] >> bits) | (i ? h[i - 1] << (8 - bits) : 0));
	}
	limbs el = mn.from_bytes(h.data(), h.size());
	while (!mn.below(el)) el = mn.sub(el, mn.modulus());

	const limbs u1 = mn.from_mont(mn.mul(mn.to_mont(el), w)), u2 = mn.from_mont(mn.mul(mn.to_mont(rl), w));
	std::vector<uint8_t> u1b(fl), u2b(fl), pt(1 + 2 * fl);
	mn.to_bytes(u1, u1b.data(), fl);
	mn.to_bytes(u2, u2b.data(), fl);
	const int rc = pk_ec(c, gb.data(), Q, u1b.data(), fl, u2b.data(), fl, pt.data());
	if (rc == PK_INFINITY) return PK_INVALID;
	if (rc != PK_OK) return PK_BAD;

	limbs xr = mn.from_bytes(&pt[1], fl);
	while (!mn.below(xr)) xr = mn.sub(xr, mn.modulus());
	return xr == rl ? PK_OK : PK_INVALID;
}
