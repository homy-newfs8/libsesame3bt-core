#include "crypt_random.h"
#include <inttypes.h>
#include "debug.h"
#include "libsesame3bt/util.h"

namespace libsesame3bt::core {

using util::to_ptr;

bool Random::static_initialized = [] {
#if USE_PSA_CRYPT
	if (psa_crypto_init() != PSA_SUCCESS) {
		DEBUG_PRINTLN("psa_crypto_init failed");
		return false;
	}
#else
	if (mbedtls_ctr_drbg_seed(&rng_ctx, mbedtls_entropy_func, &ent_ctx, nullptr, 0) != 0) {
		DEBUG_PRINTLN("drbg_seed failed");
		return false;
	}
#endif
	return true;
}();

bool
Random::get_random(std::byte* out, size_t size) {
#if USE_PSA_CRYPT
	if (auto rc = psa_generate_random(to_ptr(out), size); rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": psa_generate_random failed\n", rc);
		return false;
	}
#else
	int mbrc;
	if ((mbrc = mbedtls_ctr_drbg_random(&rng_ctx, to_ptr(out), size)) != 0) {
		DEBUG_PRINTF("%" PRId32 ": drbg_random failed\n", mbrc);
		return false;
	}
#endif
	return true;
}

}  // namespace libsesame3bt::core
