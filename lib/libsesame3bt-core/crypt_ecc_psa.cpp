#include "crypt_ecc.h"

#if USE_PSA_CRYPT
#include <inttypes.h>
#include <psa/crypto.h>
#include "Sesame.h"
#include "debug.h"
#include "libsesame3bt/util.h"

namespace libsesame3bt::core {

using util::to_cptr;
using util::to_ptr;

bool Ecc::static_initialized = [] {
	if (psa_crypto_init() != PSA_SUCCESS) {
		DEBUG_PRINTLN("psa_crypto_init failed");
		return false;
	}
	return true;
}();

bool
Ecc::generate_keypair() {
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

	std::array<std::byte, SK_SIZE> sk_bin;
	util::hex2bin("37867522cb0f71551540e2c495872600a05514dff13a46ee78e835711ec2525a", sk_bin);
	auto rc = psa_import_key(&attr, to_cptr(sk_bin), sk_bin.size(), &sk_id);
	// auto rc = psa_generate_key(&attr, &sk_id);
	psa_reset_key_attributes(&attr);
	if (rc != PSA_SUCCESS) {
		return false;
	}
	have_keypair = true;
	return true;
}

bool
Ecc::export_pk(std::array<std::byte, PK_SIZE>& binary) {
	if (!have_keypair) {
		DEBUG_PRINTLN("Keypair not generated");
		return false;
	}
	std::array<std::byte, 1 + PK_SIZE> temp;
	size_t out_len;
	if (auto rc = psa_export_public_key(sk_id, to_ptr(temp), sizeof(temp), &out_len); rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": psa_export_public_key failed\n", rc);
		return false;
	}
	if (out_len != sizeof(temp)) {
		DEBUG_PRINTLN("export pk length not match");
		return false;
	}
	std::copy(temp.data() + 1, temp.data() + temp.size(), binary.data());
	return true;
}

bool
Ecc::derive_secret(const std::array<std::byte, PK_SIZE>& remote_pk_bin, std::array<std::byte, Sesame::SECRET_SIZE>& sesame_secret) {
	std::array<std::byte, SK_SIZE> secret_bin;
	if (!ecdh(remote_pk_bin, secret_bin)) {
		return false;
	}
	std::copy(std::cbegin(secret_bin), std::cbegin(secret_bin) + sizeof(sesame_secret), std::begin(sesame_secret));

	return true;
}

bool
Ecc::ecdh(const std::array<std::byte, Sesame::PK_SIZE>& remote_pk, std::array<std::byte, Ecc::SK_SIZE>& shared_secret) {
	std::array<std::byte, 1 + PK_SIZE> temp;
	temp[0] = std::byte{0x04};  // uncompressed point format
	std::copy(remote_pk.cbegin(), remote_pk.cend(), temp.begin() + 1);
	size_t out_len;
	if (auto rc = psa_raw_key_agreement(PSA_ALG_ECDH, sk_id, to_cptr(temp), sizeof(temp), to_ptr(shared_secret),
	                                    sizeof(shared_secret), &out_len);
	    rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": psa_raw_key_agreement failed\n", rc);
		return false;
	}
	if (out_len != sizeof(shared_secret)) {
		DEBUG_PRINTLN("ecdh length not match");
		return false;
	}
	return true;
}

}  // namespace libsesame3bt::core

#endif  // !USE_PSA_CRYPT
