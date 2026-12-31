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
Don't hold references, pointers or iterators across operations that can reallocate (`push_back`, `insert`, `erase`, `resize`). Keep indices or stable handles, or use containers with stable addresses. AddressSanitizer reports this, but only in a run where `push_back` really reallocates: while the vector has spare capacity, the bug stays invisible.
