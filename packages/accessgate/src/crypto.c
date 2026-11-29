#include "crypto.h"
#include "sha256.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char TOKEN_ALPHABET[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

static int read_urandom(uint8_t *buf, size_t len)
{
	int fd = open("/dev/urandom", O_RDONLY);
	size_t off = 0;

	if (fd < 0)
		return -1;
	while (off < len) {
		ssize_t n = read(fd, buf + off, len - off);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)n;
	}
	close(fd);
	return 0;
}

static void to_hex(const uint8_t *in, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[i * 2] = hex[(in[i] >> 4) & 0xf];
		out[i * 2 + 1] = hex[in[i] & 0xf];
	}
	out[len * 2] = '\0';
}

static int from_hex(const char *in, uint8_t *out, size_t out_len)
{
	size_t i;

	for (i = 0; i < out_len; i++) {
		unsigned int v = 0;
		int j;

		for (j = 0; j < 2; j++) {
			char c = in[i * 2 + j];
			v <<= 4;
			if (c >= '0' && c <= '9')
				v |= (unsigned int)(c - '0');
			else if (c >= 'a' && c <= 'f')
				v |= (unsigned int)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F')
				v |= (unsigned int)(c - 'A' + 10);
			else
				return -1;
		}
		out[i] = (uint8_t)v;
	}
	return 0;
}

int ag_crypto_gen_token(char *out_code, size_t out_sz)
{
	uint8_t rnd[16];
	size_t alpha_len = sizeof(TOKEN_ALPHABET) - 1;
	int idx = 0;
	int i;

	if (out_sz < 15)
		return -1;
	if (read_urandom(rnd, sizeof(rnd)) != 0)
		return -1;

	for (i = 0; i < 12; i++) {
		if (i == 4 || i == 8)
			out_code[idx++] = '-';
		out_code[idx++] = TOKEN_ALPHABET[rnd[i] % alpha_len];
	}
	out_code[idx] = '\0';
	return 0;
}

int ag_crypto_gen_session_id(char *out_sid, size_t out_sz)
{
	uint8_t rnd[16];

	if (out_sz < 35)
		return -1;
	if (read_urandom(rnd, sizeof(rnd)) != 0)
		return -1;
	out_sid[0] = 'S';
	out_sid[1] = '_';
	to_hex(rnd, sizeof(rnd), out_sid + 2);
	return 0;
}

int ag_crypto_normalize_token(const char *in, char *out, size_t out_sz)
{
	size_t i, o = 0;

	if (!in || out_sz < 4)
		return -1;

	for (i = 0; in[i] != '\0'; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		if (!isalnum(c))
			return -1;
		if (o + 1 >= out_sz)
			return -1;
		out[o++] = (char)toupper(c);
	}
	out[o] = '\0';
	return o > 0 ? 0 : -1;
}

static void compute_salted_digest(const uint8_t salt[16], const char *norm, uint8_t digest[AG_SHA256_DIGEST_SIZE])
{
	struct ag_sha256_ctx ctx;

	ag_sha256_init(&ctx);
	ag_sha256_update(&ctx, salt, 16);
	ag_sha256_update(&ctx, ":", 1);
	ag_sha256_update(&ctx, norm, strlen(norm));
	ag_sha256_final(&ctx, digest);
}

int ag_crypto_hash_token(const char *raw_code, char *out_hash, size_t out_sz)
{
	char norm[64];
	uint8_t salt[16];
	uint8_t digest[AG_SHA256_DIGEST_SIZE];
	char salt_hex[33];
	char dig_hex[65];

	if (out_sz < 102)
		return -1;
	if (ag_crypto_normalize_token(raw_code, norm, sizeof(norm)) != 0)
		return -1;
	if (read_urandom(salt, sizeof(salt)) != 0)
		return -1;

	compute_salted_digest(salt, norm, digest);
	to_hex(salt, sizeof(salt), salt_hex);
	to_hex(digest, sizeof(digest), dig_hex);
	snprintf(out_hash, out_sz, "v1:%s:%s", salt_hex, dig_hex);
	return 0;
}

bool ag_crypto_verify_token(const char *raw_code, const char *stored_hash)
{
	char norm[64];
	uint8_t salt[16];
	uint8_t expected[AG_SHA256_DIGEST_SIZE];
	uint8_t actual[AG_SHA256_DIGEST_SIZE];
	uint8_t diff = 0;
	size_t i;

	if (!raw_code || !stored_hash)
		return false;
	if (strncmp(stored_hash, "v1:", 3) != 0)
		return false;
	if (strlen(stored_hash) != 3 + 32 + 1 + 64)
		return false;
	if (stored_hash[3 + 32] != ':')
		return false;
	if (ag_crypto_normalize_token(raw_code, norm, sizeof(norm)) != 0)
		return false;
	if (from_hex(stored_hash + 3, salt, sizeof(salt)) != 0)
		return false;
	if (from_hex(stored_hash + 3 + 32 + 1, expected, sizeof(expected)) != 0)
		return false;

	compute_salted_digest(salt, norm, actual);
	for (i = 0; i < AG_SHA256_DIGEST_SIZE; i++)
		diff |= (uint8_t)(actual[i] ^ expected[i]);

	return diff == 0;
}
