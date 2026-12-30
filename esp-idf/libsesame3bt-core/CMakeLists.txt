cmake_minimum_required(VERSION 3.16.0)

set(SESAME3BT_CORE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../lib/libsesame3bt-core")
set(SESAME3BT_CORE_FILES
    ClientCore.cpp
    ClientCoreImpl.cpp
    crypt_ecc.cpp
    crypt_ecc_psa.cpp
    crypt_random.cpp
    crypt.cpp
    crypt_psa.cpp
    os2_iv.cpp
    os2.cpp
    os3_iv.cpp
    os3.cpp
    scanner.cpp
    ServerCore.cpp
    ServerCoreImpl.cpp
    transport.cpp
    util.cpp
)

set(SESAME3BT_CORE_SRCS ${SESAME3BT_CORE_FILES})
list(TRANSFORM SESAME3BT_CORE_SRCS PREPEND "${SESAME3BT_CORE_DIR}/")

idf_component_register(SRCS ${SESAME3BT_CORE_SRCS}
	INCLUDE_DIRS "${SESAME3BT_CORE_DIR}/include"
	PRIV_REQUIRES esp_timer mbedtls)

target_compile_options(${COMPONENT_LIB} PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wformat=2 -Wconversion -Wtrampolines -Wimplicit-fallthrough -Wsuggest-override -Wframe-larger-than=64>
)
