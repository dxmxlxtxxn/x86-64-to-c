#pragma once
#include <stdint.h>
#include <stddef.h>
/* x86-64 SysV va_list element (guest memory layout) */
typedef struct {
    uint32_t gp_offset;
    uint32_t fp_offset;
    uint64_t overflow_arg_area;
    uint64_t reg_save_area;
} xva_t;
int rt_vformat(char *buf, size_t cap, const char *fmt, xva_t *v);
