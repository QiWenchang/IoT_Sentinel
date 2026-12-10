#ifndef IOT_PUBLIC_API_H
#define IOT_PUBLIC_API_H
#include <stddef.h>
void *copy_packet(const unsigned char *source, size_t length);
void *copy_bounded(const unsigned char *source, size_t length);
void *copy_fixed(const unsigned char *source, size_t ignored);
#endif
