#pragma once
#include <array>
#include <cstdint>
#include <string_view>
#include <variant>
#include "Sesame.h"
#include "os2.h"
#include "os3.h"

namespace libsesame3bt::core {

class Handler {
 public:
	template <typename T>
	Handler(std::in_place_type_t<T> t, SesameClientCoreImpl* client, SesameBLETransport& transport, CryptHandler& crypt)
	    : handler(t, client, transport, crypt) {}
	result_t init() {
		return std::visit([](auto& v) { return v.init(); }, handler);
	}
	result_t set_keys(std::string_view pk_str, std::string_view secret_str) {
		return std::visit([pk_str, secret_str](auto& v) { return v.set_keys(pk_str, secret_str); }, handler);
	}
	result_t set_keys(const std::array<std::byte, Sesame::PK_SIZE>& public_key,
	                  const std::array<std::byte, Sesame::SECRET_SIZE>& secret_key) {
		return std::visit([public_key, secret_key](auto& v) { return v.set_keys(public_key, secret_key); }, handler);
	}
	result_t send_command(Sesame::op_code_t op_code,
	                      Sesame::item_code_t item_code,
	                      const std::byte* data,
	                      size_t data_size,
	                      bool is_crypted) {
		return std::visit([op_code, item_code, data, data_size,
		                   is_crypted](auto& v) { return v.send_command(op_code, item_code, data, data_size, is_crypted); },
		                  handler);
	}
	size_t get_max_history_tag_size() const {
		return std::visit([](auto& v) { return v.get_max_history_tag_size(); }, handler);
	}

	result_t handle_publish_initial(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_publish_initial(in, in_len); }, handler);
	}
	result_t handle_response_login(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_response_login(in, in_len); }, handler);
	}
	result_t handle_publish_mecha_setting(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_publish_mecha_setting(in, in_len); }, handler);
	}
	result_t handle_publish_mecha_status(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_publish_mecha_status(in, in_len); }, handler);
	}
	result_t handle_response_mecha_status(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_response_mecha_status(in, in_len); }, handler);
	}
	result_t handle_history(const std::byte* in, size_t in_len) {
		return std::visit([in, in_len](auto& v) { return v.handle_history(in, in_len); }, handler);
	}
	uint8_t get_cmd_tag_size(uint8_t tag_len) const {
		return std::visit([tag_len](auto& v) { return v.get_cmd_tag_size(tag_len); }, handler);
	}

	static constexpr uint8_t MAX_HISTORY_TAG_SIZE = std::max(OS2Handler::MAX_HISTORY_TAG_SIZE, OS3Handler::MAX_HISTORY_TAG_SIZE);

 private:
	std::variant<OS3Handler, OS2Handler> handler;
};

}  // namespace libsesame3bt::core
