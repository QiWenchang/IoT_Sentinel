/* Approximate platform guard for compile-only development analysis. */
#pragma once
#define ESP_RETURN_ON_FALSE(expr, code, ...) do { if (!(expr)) return (code); } while (0)
