#include "crypt_select.h"
#if USE_PSA_CRYPT

#include <inttypes.h>
#include <cstddef>
#include "crypt.h"
#include "debug.h"
#include "libsesame3bt/util.h"

namespace libsesame3bt::core {

bool CryptHandler::static_initialized = [] {
	if (psa_crypto_init() != PSA_SUCCESS) {
		DEBUG_PRINTLN("psa_crypto_init failed");
		return false;
	}
	return true;
}();

using util::to_byte;
using util::to_cptr;
using util::to_ptr;

result_t
CryptHandler::decrypt(const std::byte* in, size_t in_len, std::byte* out, size_t out_size) {
	if (!key_prepared) {
		return result_t::invalid_state;
	}
	if (in_len < CMAC_TAG_SIZE || out_size < in_len - CMAC_TAG_SIZE) {
		return result_t::invalid_argument;
	}
	const auto& iv = as_peripheral ? c2p_iv : p2c_iv;
	size_t out_len;
	if (auto rc =
	        psa_aead_decrypt(de_key_id, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, CMAC_TAG_SIZE), to_cptr(iv), std::size(iv),
	                         to_cptr(auth_add_data), std::size(auth_add_data), to_cptr(in), in_len, to_ptr(out), out_size, &out_len);
	    rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": auth_decrypt failed\n", rc);
		return result_t::crypt_failure;
	}
	update_dec_iv();
	return result_t::success;
}

result_t
CryptHandler::encrypt(const std::byte* in, size_t in_len, std::byte* out, size_t out_size) {
	if (!key_prepared) {
		return result_t::invalid_state;
	}
	if (out_size < in_len + CMAC_TAG_SIZE) {
		return result_t::invalid_argument;
	}
	const auto& iv = as_peripheral ? p2c_iv : c2p_iv;
	size_t out_len;
	if (auto rc =
	        psa_aead_encrypt(en_key_id, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, CMAC_TAG_SIZE), to_cptr(iv), std::size(iv),
	                         to_cptr(auth_add_data), std::size(auth_add_data), to_cptr(in), in_len, to_ptr(out), out_size, &out_len);
	    rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": auth_encrypt failed\n", rc);
		return result_t::crypt_failure;
	}
	update_enc_iv();
	return result_t::success;
}

bool
CryptHandler::set_session_key(const std::byte* key,
                              size_t key_size,
                              const std::array<std::byte, Sesame::TOKEN_SIZE>& local_nonce,
                              const std::byte (&remote_nonce)[Sesame::TOKEN_SIZE]) {
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, CMAC_TAG_SIZE));
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, key_size * 8);

	auto rc = psa_import_key(&attr, to_cptr(key), key_size, &en_key_id);
	psa_reset_key_attributes(&attr);
	if (rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": import en session key failed\n", rc);
		return false;
	}
	attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, CMAC_TAG_SIZE));
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, key_size * 8);

	rc = psa_import_key(&attr, to_cptr(key), key_size, &de_key_id);
	psa_reset_key_attributes(&attr);
	if (rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": import de session key failed\n", rc);
		return false;
	}
	std::copy(key, key + auth_code.size(), std::begin(auth_code));
	init_endec_iv(local_nonce, remote_nonce);
	key_prepared = true;
	return true;
}

void
CryptHandler::reset_session_key() {
	psa_destroy_key(en_key_id);
	psa_destroy_key(de_key_id);
	key_prepared = false;
}

bool
CryptHandler::verify_auth_code(const std::byte* code) const {
	return std::equal(std::cbegin(auth_code), std::cend(auth_code), code);
}

bool
CmacAes128::set_key(const std::byte (&key)[16]) {
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_CMAC);
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, sizeof(key) * 8);

	auto rc = psa_import_key(&attr, to_cptr(key), sizeof(key), &key_id);
	psa_reset_key_attributes(&attr);
	if (rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": import sec key failed\n", rc);
		return false;
	}
	op = {};
	if (rc = psa_mac_sign_setup(&op, key_id, PSA_ALG_CMAC); rc != PSA_SUCCESS) {
		DEBUG_PRINTF("%" PRId32 ": cipher setup failed\n", rc);
		return false;
	}
	return true;
}

bool
CmacAes128::update(const std::byte* data, size_t size) {
	if (auto rc = psa_mac_update(&op, to_cptr(data), size); rc != 0) {
		psa_mac_abort(&op);
		DEBUG_PRINTF("%" PRId32 ": cmac update failed\n", rc);
		return false;
	}
	return true;
}

bool
CmacAes128::finish(std::byte (&cmac)[16]) {
	size_t mac_length;
	if (auto rc = psa_mac_sign_finish(&op, to_ptr(cmac), sizeof(cmac), &mac_length); rc != 0) {
		psa_mac_abort(&op);
		DEBUG_PRINTF("%" PRId32 ": cmac_finish failed\n", rc);
		return false;
	}
	if (mac_length != sizeof(cmac)) {
		DEBUG_PRINTLN("cmac length not match");
		return false;
	}
	return true;
}

}  // namespace libsesame3bt::core

#endif
