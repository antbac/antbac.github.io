# CWE-294
applicability: native
context: Garage door controller with a radio remote, OpenSSL HMAC (mac_ok compares with CRYPTO_memcmp)

## Vulnerable
```cpp
struct Frame {
    std::uint32_t remote_id;
    std::uint32_t counter;   // goes up by one with every button press
    std::uint8_t  command;
    std::uint8_t  mac[32];   // HMAC-SHA256 over the three fields above
};

void on_radio_frame(const Frame& f, Store& store, Door& door) {
    const auto remote = store.find_remote(f.remote_id);
    if (!remote || !mac_ok(f, remote->key))
        return;
>>>     door.execute(f.command);
}
```

## Secure
```cpp
struct Frame {
    std::uint32_t remote_id;
    std::uint32_t counter;   // goes up by one with every button press
    std::uint8_t  command;
    std::uint8_t  mac[32];   // HMAC-SHA256 over the three fields above
};

void on_radio_frame(const Frame& f, Store& store, Door& door) {
    const auto remote = store.find_remote(f.remote_id);
    if (!remote || !mac_ok(f, remote->key))
        return;
+++     if (f.counter <= remote->last_counter)
+++         return;                                       // seen before, or older
+++     if (!store.save_last_counter(f.remote_id, f.counter))  // flash, not RAM
+++         return;
    door.execute(f.command);
}
```

## Why
The remote does everything right: it puts a counter in every frame and signs it. The controller checks the signature and then ignores the counter. Someone in a parked car records one "open" frame with a cheap radio, and can play it back whenever the house looks empty.

## Fix
The controller accepts only a counter higher than the last one it saw from that remote, so a recorded frame is worthless once the original has arrived. The new value is saved **before** the door moves, in storage that survives a power cut; otherwise pulling the plug would make old recordings valid again. The attacker can't raise the counter, because the HMAC covers it. One gap remains: a frame that was recorded while the attacker jammed the door's receiver is still unused, and works until a later press gets through. A challenge from the receiver closes that gap, but needs a remote that can receive as well as send.
