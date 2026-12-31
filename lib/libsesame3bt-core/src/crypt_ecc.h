#pragma once

#include "crypt_select.h"

#if USE_PSA_CRYPT
#else
#include <mbedtls/ecp.h>
#endif

#include "Sesame.h"
#include "crypt_random.h"

namespace libsesame3bt::core {
class SesameServerCoreImpl;

class Ecc {
	friend class SesameServerCoreImpl;

 public:
	static constexpr size_t PK_SIZE = 64;
	static constexpr size_t SK_SIZE = 32;
	Ecc() {}
	Ecc(const Ecc&) = delete;
	Ecc& operator=(const Ecc&) = delete;

	bool generate_keypair();
	bool export_pk(std::array<std::byte, PK_SIZE>& binary);
	bool ecdh(const std::array<std::byte, Sesame::PK_SIZE>& remote_pk, std::array<std::byte, Ecc::SK_SIZE>& shared_secret);
	bool derive_secret(const std::array<std::byte, PK_SIZE>& remote_pk, std::array<std::byte, Sesame::SECRET_SIZE>& shared_secret);

	bool is_initialized() const { return static_initialized; }

 private:
	static bool static_initialized;
	bool have_keypair = false;

#if USE_PSA_CRYPT
	psa_key_id_t sk_id;
#else
	static inline api_wrapper<mbedtls_ecp_group> ec_grp{mbedtls_ecp_group_init, mbedtls_ecp_group_free};
	api_wrapper<mbedtls_ecp_point> pk{mbedtls_ecp_point_init, mbedtls_ecp_point_free};
	api_wrapper<mbedtls_mpi> sk{mbedtls_mpi_init, mbedtls_mpi_free};
	bool convert_binary_to_pk(const std::array<std::byte, PK_SIZE>& binary, api_wrapper<mbedtls_ecp_point>& pk);
#endif
};

}  // namespace libsesame3bt::core
