---
id: cpp
name: C / C++
ext: cpp
order: 5
frameworks: POSIX, SQLite C API, libcurl, Crow (C++ web framework)
memoryNote: C and C++ give you direct control of memory with no runtime safety net, which is why the memory-safety weaknesses in this course are native here. Modern C++ (RAII, containers, std::span, smart pointers) plus sanitizers and fuzzing remove most of them.
---

# CWE-79
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/greet")([](const crow::request& req) {
    const char* name = req.url_params.get("name");
>>>     std::string html = "<h1>Hello, " + std::string(name ? name : "") + "!</h1>";
    return crow::response(html);
});
```

## Secure
```cpp
std::string html_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;";  break;
            default:   out += c;
        }
    }
    return out;
}

CROW_ROUTE(app, "/greet")([](const crow::request& req) {
    const char* name = req.url_params.get("name");
+++     std::string html = "<h1>Hello, " + html_escape(name ? name : "") + "!</h1>";
    return crow::response(html);
});
// Crow's mustache templates escape {{name}} automatically (but not {{{name}}}).
```

## Why
The query parameter is pasted into HTML. `?name=<script>...</script>` runs in the browser of anyone who opens the link.

## Fix
Escape the five HTML metacharacters before inserting text into HTML, or use a template engine that escapes by default.

# CWE-89
applicability: native
context: SQLite C API

## Vulnerable
```c
int find_user(sqlite3 *db, const char *username) {
    char sql[512];
>>>     snprintf(sql, sizeof sql,
>>>              "SELECT id, email FROM users WHERE username = '%s'", username);
    return sqlite3_exec(db, sql, print_row, NULL, NULL);
}
```

## Secure
```c
int find_user(sqlite3 *db, const char *username) {
    sqlite3_stmt *stmt;
+++     int rc = sqlite3_prepare_v2(db,
+++         "SELECT id, email FROM users WHERE username = ?1", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return rc;
+++     sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        printf("%d %s\n", sqlite3_column_int(stmt, 0),
               (const char *)sqlite3_column_text(stmt, 1));
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}
```

## Why
`snprintf` prevents a buffer overflow but not SQL injection: `x' OR '1'='1` changes the query. `sqlite3_exec` even runs multiple statements, so `'; DROP TABLE users; --` works too.

## Fix
Prepare the statement once with a placeholder and bind the value; SQLite never parses bound values as SQL.

# CWE-352
applicability: native
context: Crow + SessionMiddleware

## Vulnerable
```cpp
CROW_ROUTE(app, "/account/email").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto& session = app.get_context<Session>(req);
    auto user = session.get("user", "");
    if (user.empty()) return crow::response(401);
>>>     db_set_email(user, req.get_body_params().get("email"));
    return crow::response(200);
});
```

## Secure
```cpp
#include <openssl/crypto.h>   // CRYPTO_memcmp: constant-time comparison

CROW_ROUTE(app, "/account/email").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto& session = app.get_context<Session>(req);
    auto user = session.get("user", "");
    if (user.empty()) return crow::response(401);

    auto body = req.get_body_params();
    std::string expected = session.get("csrf", "");      // random token stored at login
    const char* sent = body.get("csrf");
+++     if (expected.empty() || !sent || std::strlen(sent) != expected.size() ||
+++         CRYPTO_memcmp(sent, expected.data(), expected.size()) != 0) {
+++         return crow::response(403);
+++     }
    db_set_email(user, body.get("email"));
    return crow::response(200);
});
// Also issue the session cookie with SameSite=Lax; Secure; HttpOnly.
```

## Why
The handler trusts the session cookie alone. A form on another website can POST here, and the browser attaches the victim's cookie.

## Fix
Require a per-session secret token in every state-changing request and compare it in constant time; add `SameSite` to the session cookie.

# CWE-862
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/api/users/<int>").methods(crow::HTTPMethod::DELETE)
([&](const crow::request& req, int id) {
    if (!current_user(req)) return crow::response(401);
>>>     db_delete_user(id);
    return crow::response(204);
});
```

## Secure
```cpp
CROW_ROUTE(app, "/api/users/<int>").methods(crow::HTTPMethod::DELETE)
([&](const crow::request& req, int id) {
    auto user = current_user(req);
    if (!user) return crow::response(401);
+++     if (!user->has_role("admin")) return crow::response(403);
    db_delete_user(id);
    return crow::response(204);
});
```

## Why
The handler verifies the caller is logged in but never checks permissions, so every user can delete every account.

## Fix
Check the specific permission on the server for each privileged operation, ideally in a shared helper or middleware.

# CWE-787
applicability: native
context: C (binary protocol)

## Vulnerable
```c
#define NUM_SLOTS 16
static uint32_t slots[NUM_SLOTS];

void handle_set(const uint8_t *msg) {
    uint32_t index = read_u32(msg);       /* from the network */
    uint32_t value = read_u32(msg + 4);
>>>     slots[index] = value;
}
```

## Secure
```c
#define NUM_SLOTS 16
static uint32_t slots[NUM_SLOTS];

int handle_set(const uint8_t *msg) {
    uint32_t index = read_u32(msg);
    uint32_t value = read_u32(msg + 4);
+++     if (index >= NUM_SLOTS)
+++         return -1;                       /* reject instead of writing */
    slots[index] = value;
    return 0;
}
```

## Why
`index` is attacker-controlled. Any value ≥ 16 writes 4 attacker-chosen bytes at an attacker-chosen offset — a "write-what-where" primitive, which is usually enough for code execution.

## Fix
Validate every index against the array size (use unsigned types so negatives can't sneak past). In C++, `std::array::at()` throws on out-of-range access.

# CWE-22
applicability: native
context: C++17 std::filesystem

## Vulnerable
```cpp
namespace fs = std::filesystem;
const fs::path base = "/srv/app/files";

std::string read_file(const std::string& name) {
>>>     std::ifstream in(base / name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}
```

## Secure
```cpp
namespace fs = std::filesystem;
const fs::path base = fs::canonical("/srv/app/files");

std::optional<std::string> read_file(const std::string& name) {
+++     fs::path target = fs::weakly_canonical(base / name);       // resolves .. and symlinks
+++     auto [b, t] = std::mismatch(base.begin(), base.end(), target.begin(), target.end());
+++     if (b != base.end() || !fs::is_regular_file(target))      // must stay under base
+++         return std::nullopt;
    std::ifstream in(target, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(in), {}};
}
```

## Why
`../../etc/passwd` escapes the directory, and `base / "/etc/passwd"` *replaces* the base entirely because the right-hand side is absolute.

## Fix
Canonicalize the final path and compare it component-by-component with the canonical base. On Linux, `openat2()` with `RESOLVE_BENEATH` enforces this in the kernel.

# CWE-416
applicability: native
context: C++ (dangling reference)

## Vulnerable
```cpp
std::vector<Player> players;

void join(const std::string& name, Player& inviter) {
>>>     Player& host = players.at(inviter.id);     // reference into the vector
    players.push_back(Player{name});            // may reallocate the storage
>>>     host.guests += 1;                           // writes to freed memory
}
```

## Secure
```cpp
std::vector<Player> players;

void join(const std::string& name, Player& inviter) {
+++     std::size_t host_index = inviter.id;        // keep an index, not a reference
    players.push_back(Player{name});
+++     players.at(host_index).guests += 1;         // look it up again after mutation
}
```

## Why
`push_back` may move the vector's elements to a new allocation and free the old one. `host` still points into the freed block — a use-after-free that can corrupt whatever the allocator puts there next.

## Fix
Don't hold references, pointers or iterators across operations that can reallocate (`push_back`, `insert`, `erase`, `resize`). Keep indices or stable handles, or use containers with stable addresses. AddressSanitizer catches this instantly.

# CWE-125
applicability: native
context: C (Heartbleed pattern)

## Vulnerable
```c
/* packet: [2-byte length][payload...] */
void handle_heartbeat(int fd, const uint8_t *packet, size_t packet_len) {
    uint16_t claimed = (packet[0] << 8) | packet[1];
    uint8_t *reply = malloc(claimed);
    if (!reply) return;
>>>     memcpy(reply, packet + 2, claimed);   /* reads past the packet */
    send(fd, reply, claimed, 0);
    free(reply);
}
```

## Secure
```c
void handle_heartbeat(int fd, const uint8_t *packet, size_t packet_len) {
+++     if (packet_len < 2) return;
    uint16_t claimed = (packet[0] << 8) | packet[1];
+++     if (claimed > packet_len - 2) return;          /* silently drop, like the RFC says */
    uint8_t *reply = malloc(claimed);
    if (!reply) return;
    memcpy(reply, packet + 2, claimed);
    send(fd, reply, claimed, 0);
    free(reply);
}
```

## Why
The length field is trusted. A 3-byte packet claiming 65,535 bytes makes `memcpy` copy 64 KB of heap memory — private keys, session cookies, passwords — back to the attacker. This is precisely Heartbleed (CVE-2014-0160).

## Fix
Compare every length field against the amount of data actually received before using it.

# CWE-78
applicability: native
context: POSIX system() vs posix_spawn

## Vulnerable
```c
void ping_host(const char *host) {
    char cmd[256];
>>>     snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
>>>     system(cmd);
}
```

## Secure
```c
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;

int ping_host(const char *host) {
+++     if (!is_valid_hostname(host)) return -1;      /* [A-Za-z0-9.-], no leading '-' */
+++     char *const argv[] = {"ping", "-c", "1", "--", (char *)host, NULL};
    pid_t pid;
+++     if (posix_spawnp(&pid, "ping", NULL, NULL, argv, environ) != 0) return -1;
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Why
`system()` passes the string to `/bin/sh -c`, so `host = "x; rm -rf ~"` runs a second command.

## Fix
Execute the program directly with an argv array (`posix_spawnp` or `fork` + `execvp`): no shell, no metacharacters. Validate the input and use `--`.

# CWE-94
applicability: native
context: Embedded Lua interpreter

## Vulnerable
```cpp
double evaluate(const std::string& expr) {
    lua_State* L = luaL_newstate();
>>>     luaL_openlibs(L);                                  // io, os, package, ...
>>>     luaL_dostring(L, ("return " + expr).c_str());
    double result = lua_tonumber(L, -1);
    lua_close(L);
    return result;
}
```

## Secure
```cpp
static void limit_hook(lua_State* L, lua_Debug*) { luaL_error(L, "instruction limit"); }

std::optional<double> evaluate(const std::string& expr) {
+++     static const std::regex arithmetic(R"([0-9+\-*/(). ]{1,200})");
+++     if (!std::regex_match(expr, arithmetic)) return std::nullopt;

+++     lua_State* L = luaL_newstate();                    // no libraries opened at all
    lua_sethook(L, limit_hook, LUA_MASKCOUNT, 100000);  // stop runaway scripts
    std::string code = "return " + expr;
    std::optional<double> result;
+++     if (luaL_loadbufferx(L, code.data(), code.size(), "=expr", "t") == LUA_OK &&  // text only
        lua_pcall(L, 0, 1, 0) == LUA_OK && lua_isnumber(L, -1)) {
        result = lua_tonumber(L, -1);
    }
    lua_close(L);
    return result;
}
```

## Why
With all standard libraries loaded, the "expression" `os.execute('id')` or `io.open('/etc/shadow'):read('a')` runs with the server's privileges.

## Fix
Validate the input, open no libraries the code doesn't need, refuse precompiled bytecode (mode `"t"`), and bound execution time with a count hook. For plain math, a hand-written parser is even safer.

# CWE-120
applicability: native
context: C strings

## Vulnerable
```c
struct user {
    char name[32];
    int  is_admin;
};

void set_name(struct user *u, const char *input) {
>>>     strcpy(u->name, input);          /* no size check */
}
```

## Secure
```c
struct user {
    char name[32];
    int  is_admin;
};

int set_name(struct user *u, const char *input) {
+++     size_t len = strnlen(input, sizeof u->name);
+++     if (len == sizeof u->name)       /* doesn't fit with the terminator */
+++         return -1;
+++     memcpy(u->name, input, len + 1);
    return 0;
}
/* In C++: use std::string and the problem disappears. */
```

## Why
`strcpy` copies until it finds a NUL byte. Sign up as 35 `A`s: the first 32 fill `name`, and the last three plus the terminator land in `is_admin`, which is now `0x00414141`. In C anything nonzero means yes, so congratulations, you're an admin — no shellcode required.

## Fix
Check the length against the destination before copying, or use size-aware APIs. Ban `strcpy`, `strcat`, `sprintf` and `gets` in your codebase (compiler warnings and linters can enforce it).

# CWE-434
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/upload").methods(crow::HTTPMethod::PUT)
([](const crow::request& req) {
>>>     std::ofstream out("www/uploads/" + req.get_header_value("X-Filename"), std::ios::binary);
    out << req.body;
    return crow::response(201);
});
```

## Secure
```cpp
std::string random_hex(std::size_t bytes) {
    unsigned char buf[32];
    RAND_bytes(buf, static_cast<int>(bytes));     // OpenSSL CSPRNG
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < bytes; ++i) { out += hex[buf[i] >> 4]; out += hex[buf[i] & 15]; }
    return out;
}

CROW_ROUTE(app, "/upload").methods(crow::HTTPMethod::PUT)
([](const crow::request& req) {
    const std::string& body = req.body;
+++     if (body.size() > 2'000'000) return crow::response(413);
+++     std::string ext;
+++     if (body.rfind("\x89PNG\r\n\x1a\n", 0) == 0)  ext = ".png";
+++     else if (body.rfind("\xFF\xD8\xFF", 0) == 0)  ext = ".jpg";
+++     else return crow::response(415);              // type decided by content, not by client
+++     std::ofstream out("/srv/app/uploads/" + random_hex(16) + ext, std::ios::binary);
    out << body;
    return crow::response(201);
});
```

## Why
The client picks both the file name and the type. A `.html` file served from `www/` becomes stored XSS, a CGI/PHP-enabled directory makes it code execution, and `X-Filename: ../index.html` overwrites site files.

## Fix
Determine the type from the content against an allow-list, generate a random name, cap the size, and store outside the web root.

# CWE-476
applicability: native
context: Crow query parameters

## Vulnerable
```cpp
CROW_ROUTE(app, "/search")([](const crow::request& req) {
>>>     std::string term = req.url_params.get("q");     // nullptr if ?q= is missing
    return crow::response(search(term));
});
```

## Secure
```cpp
CROW_ROUTE(app, "/search")([](const crow::request& req) {
+++     const char* q = req.url_params.get("q");
+++     if (q == nullptr) return crow::response(400, "missing q");
    return crow::response(search(q));
});
```

## Why
`get()` returns `nullptr` when the parameter is absent, and constructing `std::string` from `nullptr` is undefined behaviour — typically a segfault that kills the whole server process. The same applies to unchecked `malloc`, `getenv` and `strchr` results.

## Fix
Check every pointer that can be null before use. In modern C++, prefer APIs that return `std::optional` or references.

# CWE-121
applicability: native
context: C network handler

## Vulnerable
```c
void handle_client(int fd) {
    char buf[128];
    uint32_t len;
    if (recv(fd, &len, sizeof len, MSG_WAITALL) != sizeof len) return;
>>>     recv(fd, buf, ntohl(len), MSG_WAITALL);      /* length chosen by the client */
    process(buf, ntohl(len));
}
```

## Secure
```c
void handle_client(int fd) {
    char buf[128];
    uint32_t len;
    if (recv(fd, &len, sizeof len, MSG_WAITALL) != sizeof len) return;
    len = ntohl(len);
+++     if (len > sizeof buf) return;                  /* reject oversize messages */
+++     if (recv(fd, buf, len, MSG_WAITALL) != (ssize_t)len) return;
    process(buf, len);
}
/* Build with -fstack-protector-strong -D_FORTIFY_SOURCE=3 as defense in depth. */
```

## Why
`buf` lives on the stack, right below the saved return address, and the client picks how many bytes go into it. Send a length of 1000 followed by 1000 bytes, and everything past byte 128 tramples the stack frame, including the return address, so the function "returns" wherever the attacker wrote.

## Fix
Validate the length against the buffer size before reading. Compiler hardening (stack canaries, FORTIFY_SOURCE) and NX/ASLR make exploitation harder but don't fix the bug.

# CWE-502
applicability: native
context: C (raw struct from the network)

## Vulnerable
```c
struct message {
    uint32_t type;
    char     text[64];
    void   (*handler)(struct message *);
};

void on_receive(int fd) {
    struct message msg;
>>>     recv(fd, &msg, sizeof msg, MSG_WAITALL);   /* bytes copied straight into the struct */
>>>     msg.handler(&msg);                         /* attacker-controlled function pointer */
}
```

## Secure
```c
typedef void (*handler_fn)(uint32_t type, const char *text);
static const handler_fn HANDLERS[] = { handle_ping, handle_chat, handle_quit };

void on_receive(int fd) {
    uint8_t raw[4 + 64];
    if (recv(fd, raw, sizeof raw, MSG_WAITALL) != sizeof raw) return;

+++     uint32_t type = read_u32_be(raw);                       /* parse field by field */
+++     if (type >= sizeof HANDLERS / sizeof HANDLERS[0]) return;
    char text[65];
    memcpy(text, raw + 4, 64);
    text[64] = '\0';
+++     HANDLERS[type](type, text);                             /* code chosen by us */
}
```

## Why
Copying untrusted bytes directly into a struct "deserializes" everything — including the function pointer. The attacker chooses which address the program jumps to.

## Fix
Treat the wire format as data: parse and validate each field explicitly, and never take code pointers, vtables or sizes from the input. Use schema-based formats (Protocol Buffers, FlatBuffers with the verifier) for complex messages.

# CWE-122
applicability: native
context: C (integer overflow in allocation)

## Vulnerable
```c
struct item { uint8_t data[64]; };

struct item *read_items(FILE *f, size_t *out_count) {
    uint64_t count;
    fread(&count, sizeof count, 1, f);                       /* from the file */
>>>     struct item *items = malloc(count * sizeof(struct item));   /* can wrap around */
    if (!items) return NULL;
    for (uint64_t i = 0; i < count; i++)
        fread(&items[i], sizeof(struct item), 1, f);
    *out_count = count;
    return items;
}
```

## Secure
```c
#define MAX_ITEMS 100000

struct item *read_items(FILE *f, size_t *out_count) {
    uint64_t count;
    if (fread(&count, sizeof count, 1, f) != 1) return NULL;
+++     if (count == 0 || count > MAX_ITEMS) return NULL;
+++     struct item *items = calloc(count, sizeof(struct item));  /* calloc checks overflow */
    if (!items) return NULL;
    for (uint64_t i = 0; i < count; i++) {
        if (fread(&items[i], sizeof(struct item), 1, f) != 1) { free(items); return NULL; }
    }
    *out_count = count;
    return items;
}
```

## Why
With `count = 0x0400000000000001`, `count * 64` overflows to `64`: `malloc` returns a 64-byte block, and the loop then writes far beyond it, corrupting the heap.

## Fix
Bound counts from untrusted input and let `calloc` (or `__builtin_mul_overflow`) detect overflowing size calculations.

# CWE-863
applicability: native
context: C string comparison

## Vulnerable
```c
bool is_admin(const char *role) {
>>>     return strncmp(role, "admin", strlen(role)) == 0;
}
```

## Secure
```c
bool is_admin(const char *role) {
+++     return role != NULL && strcmp(role, "admin") == 0;
}
/* C++: return std::string_view(role) == "admin"; */
```

## Why
Comparing only `strlen(role)` characters means any *prefix* of "admin" matches — including the empty string. A user whose role is `""` or `"a"` is treated as an administrator.

## Fix
Compare complete strings. Authorization checks deserve unit tests for the negative cases: empty values, prefixes, different case.

# CWE-20
applicability: native
context: C number parsing

## Vulnerable
```c
int add_to_cart(struct cart *c, const char *product, const char *qty_str) {
>>>     int qty = atoi(qty_str);          /* "-5" -> -5, "abc" -> 0, overflow is UB */
    return cart_add(c, product, qty);
}
```

## Secure
```c
#include <errno.h>
#include <stdlib.h>

int add_to_cart(struct cart *c, const char *product, const char *qty_str) {
    char *end;
    errno = 0;
    long qty = strtol(qty_str, &end, 10);
+++     if (errno != 0 || end == qty_str || *end != '\0')
+++         return -1;                    /* not a clean integer */
+++     if (qty < 1 || qty > 100)
+++         return -1;                    /* business rule */
    return cart_add(c, product, (int)qty);
}
```

## Why
`atoi` has no error reporting: negative quantities pass, junk becomes 0, and out-of-range values are undefined behaviour.

## Fix
Use `strtol`/`strtoul` with full error checking (or `std::from_chars` in C++17), then enforce the allowed range.

# CWE-284
applicability: native
context: POSIX file permissions

## Vulnerable
```c
int save_private_key(const char *path, const uint8_t *key, size_t len) {
>>>     int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);   /* world-readable */
    if (fd < 0) return -1;
    write(fd, key, len);
    close(fd);
    return 0;
}
```

## Secure
```c
int save_private_key(const char *path, const uint8_t *key, size_t len) {
+++     int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;                /* refuses to follow a planted symlink */
    ssize_t n = write(fd, key, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}
```

## Why
With a typical umask of `022`, mode `0666` produces `rw-r--r--`: every local user can read the private key. Opening without `O_EXCL | O_NOFOLLOW` also lets an attacker pre-create a symlink and redirect the write.

## Fix
Create secrets with owner-only permissions (`0600`) and safe open flags. Apply least privilege to files, directories and service accounts.

# CWE-200
applicability: native
context: C (uninitialized struct padding)

## Vulnerable
```c
struct status_reply {
    uint8_t  code;           /* 3 bytes of padding follow */
    uint32_t uptime;
    char     version[16];
};

void send_status(int fd) {
>>>     struct status_reply r;   /* stack garbage in padding and unused bytes */
    r.code = 0;
    r.uptime = get_uptime();
    strcpy(r.version, "1.4");
>>>     send(fd, &r, sizeof r, 0);
}
```

## Secure
```c
void send_status(int fd) {
+++     struct status_reply r = {0};      /* zero every byte, including padding */
    r.code = 0;
    r.uptime = get_uptime();
    snprintf(r.version, sizeof r.version, "%s", "1.4");
    send(fd, &r, sizeof r, 0);
}
/* Better: serialize field by field into a byte buffer with a fixed wire format. */
```

## Why
Padding bytes and the unused tail of `version` contain whatever was on the stack before — pointers (defeating ASLR), fragments of keys or other users' data. Kernel info leaks are often exactly this.

## Fix
Zero-initialize structures before filling them, or serialize explicit fields instead of sending raw memory.

# CWE-306
applicability: native
context: TCP management daemon

## Vulnerable
```c
void handle_command(int client, const char *line) {
    if (strcmp(line, "REBOOT") == 0) {
>>>         reboot_device();                  /* anyone who can connect can do this */
    } else if (strncmp(line, "SET_DNS ", 8) == 0) {
>>>         set_dns(line + 8);
    }
}
/* listening on 0.0.0.0:9000 */
```

## Secure
```c
#include <openssl/crypto.h>

void handle_command(struct session *s, const char *line) {
    if (!s->authenticated) {
        /* first line must be: AUTH <token> */
+++         if (strncmp(line, "AUTH ", 5) == 0 && strlen(line + 5) == TOKEN_LEN &&
+++             CRYPTO_memcmp(line + 5, admin_token, TOKEN_LEN) == 0) {
+++             s->authenticated = true;
+++         }
        return;
    }
    if (strcmp(line, "REBOOT") == 0) reboot_device();
    else if (strncmp(line, "SET_DNS ", 8) == 0) set_dns(line + 8);
}
/* Bind to 127.0.0.1 unless remote management is really needed — and then use TLS. */
```

## Why
The protocol has no authentication step at all. Embedded and appliance management ports like this are a recurring source of actively exploited vulnerabilities.

## Fix
Require authentication before any critical command, compare secrets in constant time, and limit the listening interface.

# CWE-918
applicability: native
context: libcurl

## Vulnerable
```c
CURLcode fetch_preview(const char *user_url, struct buffer *out) {
    CURL *curl = curl_easy_init();
>>>     curl_easy_setopt(curl, CURLOPT_URL, user_url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Secure
```c
static bool is_public(const struct sockaddr *sa) {
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        uint8_t a = ip >> 24, b = (ip >> 16) & 0xFF;
        return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
                 (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
                 (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127));
    }
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *ip = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        return !(IN6_IS_ADDR_LOOPBACK(ip) || IN6_IS_ADDR_LINKLOCAL(ip) ||
                 IN6_IS_ADDR_V4MAPPED(ip) || IN6_IS_ADDR_UNSPECIFIED(ip) ||
                 (ip->s6_addr[0] & 0xFE) == 0xFC);              /* fc00::/7 */
    }
    return false;
}

/* libcurl calls this with the address it is about to connect to */
static curl_socket_t open_checked(void *ctx, curlsocktype purpose, struct curl_sockaddr *a) {
+++     if (!is_public(&a->addr)) return CURL_SOCKET_BAD;
    return socket(a->family, a->socktype, a->protocol);
}

CURLcode fetch_preview(const char *user_url, struct buffer *out) {
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, user_url);
+++     curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
+++     curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
+++     curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, open_checked);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Why
libcurl supports many protocols (`file://`, `gopher://`, `dict://`) and will connect to internal addresses, so a user URL can read local files or reach the cloud metadata service.

## Fix
Restrict protocols, disable redirects, and check the actual socket address in `CURLOPT_OPENSOCKETFUNCTION` — this validates the IP libcurl really connects to, so DNS rebinding doesn't help the attacker.

# CWE-77
applicability: native
context: execvp (argument injection)

## Vulnerable
```c
int clone_repo(const char *repo_url, const char *dest) {
    pid_t pid = fork();
    if (pid == 0) {
>>>         execlp("git", "git", "clone", repo_url, dest, (char *)NULL);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Secure
```c
int clone_repo(const char *repo_url, const char *dest) {
+++     if (strncmp(repo_url, "https://", 8) != 0 || !is_allowed_repo(repo_url))
+++         return -1;                                  /* scheme + host allow-list */
    pid_t pid = fork();
    if (pid == 0) {
+++         execlp("git", "git", "clone", "--", repo_url, dest, (char *)NULL);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Why
There's no shell, but git interprets arguments that start with `-`: `--upload-pack=/bin/sh -c ...` as the URL makes git execute a command. `ext::` URLs are another git-specific trick.

## Fix
Validate the value (require `https://` and allowed hosts) and pass `--` so it can only be a positional argument.

# CWE-639
applicability: native
context: SQLite C API

## Vulnerable
```c
int load_invoice(sqlite3 *db, int user_id, int invoice_id, struct invoice *out) {
    sqlite3_stmt *st;
>>>     sqlite3_prepare_v2(db, "SELECT amount, note FROM invoices WHERE id = ?1", -1, &st, NULL);
    sqlite3_bind_int(st, 1, invoice_id);
    int rc = read_invoice_row(st, out);
    sqlite3_finalize(st);
    return rc;
}
```

## Secure
```c
int load_invoice(sqlite3 *db, int user_id, int invoice_id, struct invoice *out) {
    sqlite3_stmt *st;
+++     sqlite3_prepare_v2(db,
+++         "SELECT amount, note FROM invoices WHERE id = ?1 AND owner_id = ?2", -1, &st, NULL);
    sqlite3_bind_int(st, 1, invoice_id);
+++     sqlite3_bind_int(st, 2, user_id);
    int rc = read_invoice_row(st, out);
    sqlite3_finalize(st);
    return rc;
}
```

## Why
The query is safely parameterized (no SQL injection) but it never uses `user_id`, so any user can load any invoice by guessing IDs.

## Fix
Make ownership part of the query, so records belonging to other users are never returned.

# CWE-770
applicability: native
context: HTTP body handling

## Vulnerable
```c
char *read_body(int fd, const struct headers *h) {
    size_t len = strtoull(get_header(h, "Content-Length"), NULL, 10);
>>>     char *body = malloc(len + 1);         /* client decides how much we allocate */
    if (!body) return NULL;
    read_exact(fd, body, len);
    body[len] = '\0';
    return body;
}
```

## Secure
```c
#define MAX_BODY (1024 * 1024)                /* 1 MiB */

char *read_body(int fd, const struct headers *h) {
    const char *cl = get_header(h, "Content-Length");
    if (!cl) return NULL;
    char *end;
    errno = 0;
    unsigned long long len = strtoull(cl, &end, 10);
+++     if (errno || *end != '\0' || len > MAX_BODY)
+++         return NULL;                        /* respond 413 Payload Too Large */
    char *body = malloc(len + 1);
    if (!body) return NULL;
    if (read_exact(fd, body, len) != 0) { free(body); return NULL; }
    body[len] = '\0';
    return body;
}
```

## Why
A client sends `Content-Length: 4000000000` (and maybe a trickle of data). Each connection pins gigabytes of memory; a few connections exhaust the server. `len + 1` can also wrap to `0` for `SIZE_MAX`.

## Fix
Enforce upper bounds on everything a client can make you allocate, plus connection limits and read timeouts.

# CWE-798
applicability: native
context: Embedded device web admin

## Vulnerable
```c
#define ADMIN_USER   "admin"
>>> #define SUPPORT_PASS "Sv3nd0r!2018"     /* same on every unit we ship */

bool check_login(const char *user, const char *pass) {
>>>     if (strcmp(user, "support") == 0 && strcmp(pass, SUPPORT_PASS) == 0)
        return true;                       /* "maintenance" backdoor */
    return strcmp(user, ADMIN_USER) == 0 && verify_hash(pass, cfg_admin_hash());
}
```

## Secure
```c
#define ADMIN_USER "admin"

bool check_login(const char *user, const char *pass) {
+++     if (!cfg_admin_hash())                /* no password set yet: only the */
+++         return false;                     /* first-boot setup page is reachable */
+++     return strcmp(user, ADMIN_USER) == 0 && verify_hash(pass, cfg_admin_hash());
}

/* First boot: the owner must choose a password, or the device uses a unique
   random one printed on its label. Stored only as a salted hash (e.g. Argon2id). */
```

## Why
The support password is identical on every device and can't be changed by the owner. Running `strings firmware.bin` reveals it, and once one person publishes it, every unit on the internet is open. This is how the Mirai botnet took over hundreds of thousands of cameras and routers in 2016, using a short list of factory default logins.

## Fix
There is no shared account: each device has only the owner's credential, set on first boot (or a unique per-device default), stored as a salted hash. Vendor support should use an owner-approved, per-device and revocable mechanism instead of a universal password.

# CWE-915
applicability: native
context: Crow web framework

## Vulnerable
```cpp
struct Field { const char *name; std::string User::*member; };

static const Field USER_FIELDS[] = {          // also used to load rows from the DB
    {"display_name", &User::display_name},
    {"bio",          &User::bio},
    {"role",         &User::role},
};

void apply_update(User &u, const crow::json::rvalue &body) {
    for (const auto &kv : body)
        for (const auto &f : USER_FIELDS)
>>>             if (kv.key() == f.name)
>>>                 u.*(f.member) = kv.s();
}
```

## Secure
```cpp
struct Field { const char *name; std::string User::*member; bool user_editable; };

static const Field USER_FIELDS[] = {
    {"display_name", &User::display_name, true},
    {"bio",          &User::bio,          true},
+++     {"role",         &User::role,         false},   // admin API only
};

bool apply_update(User &u, const crow::json::rvalue &body) {
    for (const auto &kv : body) {                       // validate everything first...
        const Field *f = find_field(USER_FIELDS, kv.key());
+++         if (!f || !f->user_editable) return false;      // caller responds 400
    }
    for (const auto &kv : body)                         // ...then write
        u.*(find_field(USER_FIELDS, kv.key())->member) = kv.s();
    return true;
}
```

## Why
The field table describes *every* column so it can be reused for loading users from the database, and the update handler reuses it too. Any key that matches a column is written, so `{"role": "admin"}` in the profile request is accepted. Generic "apply these key/value pairs" code is the C++ version of `setattr` in a loop.

## Fix
Each field records whether a user may change it, and the update refuses the whole request if any key is unknown or not editable. Role changes go through a separate admin-only endpoint. Validate everything before writing anything, so a rejected request leaves `u` unchanged.
