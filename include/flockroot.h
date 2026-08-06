#ifndef FLOCKROOT_H
#define FLOCKROOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);

#ifdef __cplusplus
}
#endif

#endif
