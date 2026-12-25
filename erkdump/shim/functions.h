#ifndef _FUNCTIONS_H_
#define _FUNCTIONS_H_
#include <stdint.h>
uint64_t lv1_peek(uint64_t addr);
void     lv1_poke(uint64_t addr, uint64_t value);
uint64_t lv2_peek(uint64_t addr);
void     lv2_poke(uint64_t addr, uint64_t value);
void     lv2_poke8(uint64_t addr, uint8_t value);
void     lv2_poke16(uint64_t addr, uint16_t value);
void     lv2_poke32(uint64_t addr, uint32_t value);
#endif
