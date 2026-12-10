/* Compile-only substitute, not the real scheduler/event implementation. */
#pragma once
#include <stddef.h>
#define ESP_EVENT_DECLARE_BASE(name) extern const char *name
#define ESP_EVENT_DEFINE_BASE(name) const char *name = #name
#define portMAX_DELAY 0
int esp_event_post(const char *base, int id, const void *data, size_t size, int wait);
