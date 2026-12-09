// code project by isaiah heard and adam white
// person responsible: Adam White

// User accounts, saved to a file (design doc section 4).
//
// We never store passwords. We store an Argon2id hash made by libsodium's
// crypto_pwhash_str. Each hash string has its own random salt and the cost
// settings built in, like:
//   $argon2id$v=19$m=65536,t=2,p=1$<salt>$<hash>
// Argon2id is slow on purpose and needs lots of memory, so someone who steals
// the file can only try a few guesses per second instead of billions.
//
// File format: one "username:hash" line per user. The file is created with
// mode 0600 (only our server's user can read it).
//
// First login with a new username creates the account with that password.
#pragma once

#include <mutex>
#include <string>
#include <unordered_map>

namespace chat {

class UserStore {
public:
    // fast = tiny Argon2 settings, ONLY for unit tests so they run quickly.
    UserStore(std::string path, bool fast);

    bool load();  // false if the file exists but can't be read

    enum class Result { Ok, Created, WrongPassword, WeakPassword, Error };

    // Checks the password, or creates the account if the name is new.
    Result loginOrRegister(const std::string& username, const std::string& password);

    static constexpr size_t kMinPassword = 8;

private:
    bool append(const std::string& username, const std::string& hash);

    std::string path_;
    bool fast_;
    std::mutex mu_;  // leaf lock. never held while hashing (hashing is slow)
    std::unordered_map<std::string, std::string> hashes_;
};

}  // namespace chat
