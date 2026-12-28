#pragma once

#if __has_include(<esp_idf_version.h>)
#include <esp_idf_version.h>
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
#define USE_PSA_CRYPT 1
#else
#define USE_PSA_CRYPT 0
#endif
#else
#define USE_PSA_CRYPT 0
#endif
