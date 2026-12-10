/* Compile-only substitute: removes logging calls and their arguments. */
#pragma once
#define ESP_LOGE(...) ((void)0)
#define ESP_LOGW(...) ((void)0)
#define ESP_LOGI(...) ((void)0)
#define ESP_LOGD(...) ((void)0)
#define ESP_LOG_DEBUG 0
#define ESP_LOG_BUFFER_HEX_LEVEL(...) ((void)0)
