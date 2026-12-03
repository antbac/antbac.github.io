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
