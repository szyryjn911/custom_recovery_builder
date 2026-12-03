#!/usr/bin/env python3
"""Patch TWRP/OrangeFox system/vold Decrypt.cpp so a keystore2 based recovery can
decrypt Android 11 (keystore1) synthetic-password keys.

keystore2 only looks the key up as SELINUX/103 (lockSettings). Android 11 stored it as the
legacy blob /data/misc/keystore/user_0/1000_USRPKEY_synthetic_password_<handle>.
On KEY_NOT_FOUND we read that blob ourselves and hand the raw keymaster blob to
keystore2 with Domain::BLOB (upgrading it first if the TEE asks for it).

Usage: python3 ks1_fallback_patch.py path/to/system/vold/Decrypt.cpp
EXPERIMENTAL / untested on device.
"""
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "system/vold/Decrypt.cpp"
s = open(path).read()

if "legacyKeystore1Operation" in s:
    sys.exit("Already patched: " + path)

HELPER = r'''	/* Android <= 11 (keystore1) kept the synthetic password key as a legacy blob file
	 * /data/misc/keystore/user_0/1000_USRPKEY_<alias>. keystore2 does not map that to our
	 * SELINUX/lockSettings lookup, so read it ourselves and pass the raw keymaster blob
	 * (Domain::BLOB). EXPERIMENTAL. */
	bool legacyKeystore1Operation(const std::shared_ptr<ks2::IKeystoreService>& keystore,
			const std::string& alias, const std::vector<keymint::KeyParameter>& params,
			ks2::CreateOperationResponse* opResponse) {
		std::string data;
		bool found = false;
		for (const char* dir : { "/data/misc/keystore/user_0/", "/tmp/misc/keystore/user_0/" }) {
			if (android::base::ReadFileToString(std::string(dir) + "1000_USRPKEY_" + alias, &data)) {
				found = true;
				break;
			}
		}
		if (!found) {
			printf("legacy keystore1 blob not found\n");
			return false;
		}
		// blobv3: version(1) type(1) flags(1) info(1) vector(16) digest(16) length(be32) value[length]
		if (data.size() < 40 || (uint8_t)data[0] != 3 || (uint8_t)data[1] != 4) {
			printf("unsupported legacy keystore1 blob\n");
			return false;
		}
		uint8_t flags = (uint8_t)data[2];
		if (flags & 0x05) { // encrypted / super encrypted: needs the unlocked keystore1 master key
			printf("legacy keystore1 blob is encrypted (flags 0x%02x)\n", flags);
			return false;
		}
		uint32_t len = 0;
		memcpy(&len, data.data() + 36, sizeof(len));
		len = ntohl(len);
		if (len == 0 || 40 + (size_t)len > data.size()) {
			printf("bad legacy keystore1 blob length\n");
			return false;
		}
		std::vector<uint8_t> blob(data.begin() + 40, data.begin() + 40 + len);
		std::shared_ptr<ks2::IKeystoreSecurityLevel> secLevel;
		auto src = keystore->getSecurityLevel(keymint::SecurityLevel::TRUSTED_ENVIRONMENT, &secLevel);
		if (!src.isOk() || !secLevel) {
			printf("getSecurityLevel failed\n");
			return false;
		}
		ks2::KeyDescriptor desc;
		desc.domain = ks2::Domain::BLOB;
		desc.nspace = 0;
		desc.alias = std::nullopt;
		desc.blob = blob;
		for (int attempt = 0; attempt < 2; attempt++) {
			auto rc = secLevel->createOperation(desc, params, false, opResponse);
			if (rc.isOk()) {
				printf("legacy keystore1 blob: operation created\n");
				return true;
			}
			int err = unwrapError(rc);
			printf("legacy keystore1 blob: createOperation error %d\n", err);
			if (attempt == 0 && err == (int)keymint::ErrorCode::KEY_REQUIRES_UPGRADE) {
				std::vector<uint8_t> upgraded;
				auto urc = secLevel->upgradeKey(desc, {}, &upgraded);
				if (!urc.isOk()) {
					printf("legacy keystore1 blob: upgradeKey failed\n");
					return false;
				}
				desc.blob = upgraded;
				continue;
			}
			return false;
		}
		return false;
	}

'''

NEW_BLOCK = r'''ks2::CreateOperationResponse encOperationResponse;
			::ndk::SpAIBinder keystoreBinder(AServiceManager_checkService("android.system.keystore2.IKeystoreService/default"));
			auto keystore = ks2::IKeystoreService::fromBinder(keystoreBinder);
			ks2::KeyEntryResponse keyEntryResponse;
			auto rc = keystore->getKeyEntry(keyDescriptor(keystore_alias), &keyEntryResponse);
			if (rc.isOk()) {
				std::variant<int, ks2::KeyEntryResponse> response = keyEntryResponse;
				auto keyResponse = std::get<ks2::KeyEntryResponse>(response);
				auto begin_rc = keyResponse.iSecurityLevel->createOperation(
					keyResponse.metadata.key, begin_params.vector_data(), true,
					&encOperationResponse);
				if (!begin_rc.isOk()) {
					printf("Begin Operation failed\n");
					return disk_decryption_secret_key;
				}
			} else {
				auto error = unwrapError(rc);
				if (ks2::ResponseCode(error) != ks2::ResponseCode::KEY_NOT_FOUND) {
					printf("Failed to get key entry: %s\n", rc.getDescription().c_str());
					return disk_decryption_secret_key;
				}
				printf("key not found in keystore2, trying legacy keystore1 blob\n");
				if (!legacyKeystore1Operation(keystore, keystore_alias, begin_params.vector_data(), &encOperationResponse)) {
					return disk_decryption_secret_key;
				}
			}'''

# 1) includes
inc = "#include <aidl/android/system/keystore2/IKeystoreService.h>"
if inc not in s:
    sys.exit("ERROR: include anchor not found")
s = s.replace(inc, "#include <arpa/inet.h>\n#include <aidl/android/system/keystore2/IKeystoreSecurityLevel.h>\n" + inc, 1)

# 2) helper before copySqliteDb()
anchor = "\tvoid copySqliteDb() {"
if s.count(anchor) != 1:
    sys.exit("ERROR: copySqliteDb anchor not unique/found")
s = s.replace(anchor, HELPER + anchor, 1)

# 3) replace the getKeyEntry + createOperation block
start = s.index("ks2::KeyEntryResponse keyEntryResponse;")
e = s.index('printf("Begin Operation failed\\n");', start)
e2 = s.index("}", s.index("return disk_decryption_secret_key;", e)) + 1
s = s[:start] + NEW_BLOCK + s[e2:]

open(path + ".orig", "w").write(open(path).read())
open(path, "w").write(s)
print("Patched", path, "(backup:", path + ".orig)")
