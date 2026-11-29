#ifndef AG_SHA256_H
#define AG_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define AG_SHA256_DIGEST_SIZE 32

struct ag_sha256_ctx {
	uint32_t state[8];
	uint64_t count;
	uint8_t buf[64];
};

void ag_sha256_init(struct ag_sha256_ctx *ctx);
void ag_sha256_update(struct ag_sha256_ctx *ctx, const void *data, size_t len);
void ag_sha256_final(struct ag_sha256_ctx *ctx, uint8_t out[AG_SHA256_DIGEST_SIZE]);
void ag_sha256(const void *data, size_t len, uint8_t out[AG_SHA256_DIGEST_SIZE]);

#endif
