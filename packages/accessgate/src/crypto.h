#ifndef AG_CRYPTO_H
#define AG_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>

int ag_crypto_gen_token(char *out_code, size_t out_sz);
int ag_crypto_gen_session_id(char *out_sid, size_t out_sz);
int ag_crypto_normalize_token(const char *in, char *out, size_t out_sz);
int ag_crypto_hash_token(const char *raw_code, char *out_hash, size_t out_sz);
bool ag_crypto_verify_token(const char *raw_code, const char *stored_hash);

#endif
