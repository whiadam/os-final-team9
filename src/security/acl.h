// code project by isaiah heard and adam white
// person responsible: Adam White

// Role-based access control (design doc section 4, "ACL design").
//
// Each group keeps username -> Role. Each role turns into a bitmask of
// permissions. To check "may alice post in group 3?" we look up alice's role
// in group 3 and test the WRITE bit.
//
//   Role        READ WRITE INVITE KICK ADMIN   mask
//   OWNER        x    x     x      x    x       31
//   MODERATOR    x    x     x      x            15
//   MEMBER       x    x                          3
//   MUTED        x                               1
//   BANNED                                       0   (and can't join again)
//
// This is an ACL (the rights are stored on the object, the group), not a
// capability list (rights handed to the user to carry around).
#pragma once

#include <cstdint>

namespace chat {

enum Perm : uint8_t {
    kPermRead = 1,
    kPermWrite = 2,
    kPermInvite = 4,  // reserved: our groups are all public for now
    kPermKick = 8,
    kPermAdmin = 16,
};

// Values are also the rank: a bigger number outranks a smaller one.
// These numbers go on the wire in SetRole.
enum class Role : uint8_t {
    None = 0,      // not in the group (SetRole to None = kick)
    Banned = 1,
    Muted = 2,
    Member = 3,
    Moderator = 4,
    Owner = 5,
};

inline uint8_t permsOf(Role r) {
    switch (r) {
        case Role::Owner: return kPermRead | kPermWrite | kPermInvite | kPermKick | kPermAdmin;
        case Role::Moderator: return kPermRead | kPermWrite | kPermInvite | kPermKick;
        case Role::Member: return kPermRead | kPermWrite;
        case Role::Muted: return kPermRead;
        default: return 0;  // None and Banned get nothing
    }
}

inline bool hasPerms(Role r, uint8_t need) { return (permsOf(r) & need) == need; }

inline const char* roleName(Role r) {
    switch (r) {
        case Role::Owner: return "owner";
        case Role::Moderator: return "moderator";
        case Role::Member: return "member";
        case Role::Muted: return "muted";
        case Role::Banned: return "banned";
        default: return "none";
    }
}

}  // namespace chat
