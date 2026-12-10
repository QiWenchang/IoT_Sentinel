#pragma once
#define STRUCT_SECTION_ITERABLE(type, name) struct type name
#define STRUCT_SECTION_START_EXTERN(type) extern struct type *section_start_##type
#define STRUCT_SECTION_START(type) section_start_##type
#define STRUCT_SECTION_COUNT(type, dst) (*(dst) = 0)
