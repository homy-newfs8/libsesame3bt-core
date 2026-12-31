# Changelog

## [v0.60.0] 2026-12-31
- libsesame3bt-core is now available as a component for both PlatformIO (pioarduino) and ESP-IDF.
- Support Mbed-TLS 4.x (PSA Crypt API)
- Stability improvements.
- Breaking change
	- The compiler flag `USE_FRAMEWORK_MBEDTLS_CMAC` has been removed. It is no longer necessary to specify this flag in environments where MBEDTLS CMAC is already included.
	- If you are using an environment where MBEDTLS is available but CMAC is not included, please specify the compiler option `-DUSE_BUNDLED_MBEDTLS_CMAC`.

## [v0.50.0] 2026-08-23
- Major change
	- Many functions now return `result_t` instead of `bool`.
	- The state changes to `state_t::active` as soon as authentication is complete. Previously, the state change was deferred until both the status and settings were received.
	- BLEBackend's `disconnect()` removed. libsesame3bt-core library do not call disconnect by itself.
	- The transport-specific library (ex. libsesame3bt) needs to manage the connection by checking the state and `result_t` value.
	- Remove `SesameClientCore::get_setting()`. Use `set_setting_callback()` instead.
	- Remove `SesameClientCore::has_setting()`.
	- `SesameServerCore::update()` returns a pair of session ID and `result_t` for one session each time it is called. Since `update()` primarily handles timeout-based session management, you should call it repeatedly to manage all sessions.

## [v0.19.0] 2026-08-15
- Add version_tag request handling on ServerCore

## [v0.18.3] 2026-08-08
- Fix SESAME Bot2/3, Bike2 incorrect status handling.

## [v0.18.2] 2026-07-23
- Fix `sesame_bot_3` os version determination.

## [v0.18.1] 2026-06-30
- Separate AES-CCM encryption and decryption contexts to improve stability.

## [v0.18.0] 2026-05-31
- API Changes
	- Add `scaled_voltage2` and `extra` to `History` (Client).
	- Add `scaled_voltage2` and `extra` to `command_callback_t` (Server).
	- Change return type of `request_status()` to `bool` (was `void`)
	- Add symbols to `model_t`: `open_sensor_2`, `sesame_touch_2`, `sesame_touch_2_pro`, `sesame_face_2`, `sesame_face_2_pro`, `sesame_face_2_ai`, `sesame_face_2_pro_ai`, `sesame_bot_3`

## [v0.17.1] 2026-04-11
- Remove useless const modifier from click()
- Debug output on ESP-IDF available.

## [v0.17.0] 2026-01-03
- Add `set_auto_send_flags()` and `set_on_login_callback()`.
- Restructure voltage handling functions.
- Add optional model parameter to `Status::voltage_to_pct()`.
- Add scaled voltage parameter to SesameServerCore `command_callback_t` (breaking change).

## [v0.16.1] 2025-12-13
- Do not drop UUID history tag with extra data. Extra data is not handled yet (may be battery voltages).
- Forbit command with uuid tag on OS2 devices.
- Add Face AI models to `Sesame::model_t`.

## [v0.16.0] 2025-11-05
- Add `lock(history_tag_type_t, UUID)` and `unlock`. Enable pretending recent Touch / Face / Remote devices.
- Add `SesameClientCore::is_key_set()`.
- Type `trigger_type_t` renamed to `history_tag_type_t`.
- Also enum value names changed in `history_tag_type_t` (Aligned with API document).

## [v0.15.0] 2025-10-25
- mecha_status_5_t flag fields updated (aligned with API spec)
- SesameServer changes
	- The default status value sent on registration / login has been changed to the appropriate value.
	- Add response values configuration functions. Can configure response status values on registration / login.
		- set_mecha_status()
		- set_mecha_setting()

## [v0.14.0] 2025-09-15
- Fix Remote, Bot2 battery voltage (was doubled)
- Support Bike 2.
- Support 2025 Aug firmware of Bot 2 / Bike 2 (lock status is supported)
- Status::motor_status() is only for SESAME bot (not Bot 2 and other devices)
- Status::stopped() is not meaningful for SESAME 3 / SESAME 4

## [v0.13.0] 2025-09-06
- Add Status::is_critical() (Reflect SESAME 5 is_critical flag)

## [v0.12.0] 2025-08-09
- Reorganize platformio.ini to build for both Arduino 3.x and 2.x.

## [v0.11.0] 2025-06-08
### Additions
- Add `uuid_to_ble_address()`, SESAME specific address conversion.
- Add `model_t` symbols (face, etc).
- Support SESAME Face / SESAME Face Pro (Battery level retrieval).

### Breaking changes
- Add `trigger_type` argument to `on_command` callback.
Support for new Sesame history tag format (May 2025).
	- If `trigger_type` has a value, the `tag` string will be a UUID (128-bit) hex string.
The human-readable tag string value appears to be managed by the SESAME Server (SESAME Biz).
	 - Touch/Remote with older firmware will send the literal tag string as before. In that case, `trigger_value` will not have a value.

## Important changes
- `struct History` has been modified to handle the new spec history in the history callback.
	- Added `trigger_type` member.
	- Maximum tag string length increased to 32 (Hexstring of UUID).
	- If `trigger_type` has a value, the `tag` string will be a UUID (128-bit) hex string.
- The tag parameter handling in `lock()`/`unlock()`/`click()` is unchanged. Specified string is passed to SESAME as is.

## [v0.10.0] 2025-05-31
- Add `has_session()` to SesameServerCore.

## [v0.9.0] 2025-02-22

- For SESAME bot (1) click(std::string_view) reverted.
- Add History member: result, record_id
- Add Status member: ret_code (valid for OS2 devices).
- Do not call history callback on corrupted responses.

## [v0.8.0] 2024-12-29

- Add Sesame Server feature

## [v0.7.0] 2024-09-14

- Support SESAME Bot 2
- Many structural changes to implement encrpyt / decrypt functionality for device side

## [v0.6.0] 2024-04-28

- Support SESAME Touch / Bike2 / Open Sensor (Tested on Touch only).
- Add `request_status()` (handled on some devices: SESAME 5 seems not handle).

## [v0.5.0] 2024-04-01

- Export some utility functions

## [v0.4.0] 2024-03-30
### Breaking changes

- remove `state_t::connected`, normal state transitions is idle -> authenticating -> active
- remove `on_connected()`

## [v0.3.0] 2024-03-24

- Make some interface accept std::string_view instead of const char *

## [v0.2.0] 2024-03-23

- Ignore duplicate "initial" packets during authentication.

## [v0.1.1] 2024-03-13

- Update README and source comment.

## [v0.1.0] 2024-03-12

### Major changes

- Extract platform independent routines from `libsesame3bt` and rename to `libsesame3bt-core`
