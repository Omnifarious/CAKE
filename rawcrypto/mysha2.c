#include "pyconfig.h"
#ifdef WORDS_BIGENDIAN
   #define BYTE_ORDER BIG_ENDIAN
#else
   #define BYTE_ORDER LITTLE_ENDIAN
#endif
#include "sha2.c"
