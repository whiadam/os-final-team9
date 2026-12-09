// code project by isaiah heard and adam white
// person responsible: Adam White

#include "security/user_store.h"

#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

namespace chat {

UserStore::UserStore(std::string path, bool fast) : path_(std::move(path)), fast_(fast) {}

bool UserStore::load() {
    std::ifstream in(path_);
    if (!in) return errno == ENOENT;  // no file yet is fine
    std::string line;
    std::lock_guard<std::mutex> lk(mu_);
    while (std::getline(in, line)) {
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        hashes_[line.substr(0, colon)] = line.substr(colon + 1);
    }
    return true;
}

bool UserStore::append(const std::string& username, const std::string& hash) {
    // O_CREAT with 0600: if we make the file, only our user can read it.
    int fd = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ::fchmod(fd, 0600);  // fix it even if someone loosened it
    std::string line = username + ":" + hash + "\n";
    bool ok = ::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size());
    ::fsync(fd);
    ::close(fd);
    return ok;
}

UserStore::Result UserStore::loginOrRegister(const std::string& username, const std::string& password) {
    std::string stored;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = hashes_.find(username);
        if (it != hashes_.end()) stored = it->second;
    }

    if (!stored.empty()) {
        // Slow on purpose. Done with NO lock held so other logins aren't stuck.
        int r = crypto_pwhash_str_verify(stored.c_str(), password.c_str(), password.size());
        return r == 0 ? Result::Ok : Result::WrongPassword;
    }

    if (password.size() < kMinPassword) return Result::WeakPassword;

    char hash[crypto_pwhash_STRBYTES];
    unsigned long long ops = fast_ ? crypto_pwhash_OPSLIMIT_MIN : crypto_pwhash_OPSLIMIT_INTERACTIVE;
    size_t mem = fast_ ? crypto_pwhash_MEMLIMIT_MIN : crypto_pwhash_MEMLIMIT_INTERACTIVE;
    if (crypto_pwhash_str(hash, password.c_str(), password.size(), ops, mem) != 0) return Result::Error;

    std::lock_guard<std::mutex> lk(mu_);
    auto it = hashes_.find(username);
    if (it != hashes_.end()) {
        // Someone registered this name while we were hashing. Check against theirs.
        stored = it->second;
        return crypto_pwhash_str_verify(stored.c_str(), password.c_str(), password.size()) == 0
                   ? Result::Ok : Result::WrongPassword;
    }
    if (!append(username, hash)) return Result::Error;
    hashes_[username] = hash;
    return Result::Created;
}

}  // namespace chat
