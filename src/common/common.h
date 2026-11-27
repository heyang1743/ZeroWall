#ifndef COMMON_H
#define COMMON_H

#include "common_types.h"

#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <fwpmu.h>
#include <stddef.h>

#if !defined(FORT_API)
#    define FORT_API extern
#endif

#define FORT_BIG_ENDIAN 0

#define LOG(...)

#ifndef NT_SUCCESS
#    define NT_SUCCESS(status) ((LONG) (status) >= 0)
#    define STATUS_SUCCESS     0
#endif

#define FORT_STATUS_USER_ERROR STATUS_INVALID_PARAMETER
#define FORT_ERROR_USER_ERROR  ERROR_INVALID_PARAMETER

/* Convert system time to seconds since 1970 */
#define SECSPERDAY 86400
#define SECS_1601_TO_1970                                                                          \
    ((369 * 365 + 89) * (INT64) SECSPERDAY) /* 1601 to 1970 is 369 years plus 89 leap days */
#define fort_system_to_unix_time(system_time) ((system_time) / 10000000 - SECS_1601_TO_1970)

#define FORT_ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))

#define FORT_ALIGN_SIZE(size, align) ((((size) + ((align) - 1)) & ~((align) - 1)))

#define UNUSED(p) ((void) (p))

#endif // COMMON_H
