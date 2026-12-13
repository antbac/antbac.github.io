# CWE-1336
applicability: native
context: Inja (Jinja-style templates for C++) SMS notifications

## Vulnerable
```cpp
#include <inja/inja.hpp>

std::string build_sms(const Shipment& s, const std::string& custom_note) {
    inja::Environment env;
    nlohmann::json data = {{"tracking", s.tracking},
                           {"courier_api_key", s.courier_api_key}};
>>>     return env.render("Parcel {{ tracking }} is on its way. " + custom_note, data);
}
```

## Secure
```cpp
#include <inja/inja.hpp>

std::string build_sms(const Shipment& s, const std::string& custom_note) {
    static inja::Environment env = [] {
        inja::Environment e;
+++         e.set_search_included_templates_in_files(false);
        return e;
    }();
+++     static const inja::Template tmpl =
+++         env.parse("Parcel {{ tracking }} is on its way. {{ note }}");
+++     nlohmann::json data = {{"tracking", s.tracking}, {"note", custom_note}};
    return env.render(tmpl, data);
}
```

## Why
The customer's note is appended to the template source. `{{ courier_api_key }}` sends the secret in the SMS, `{% include "../../../../../../etc/passwd" %}` reads a file from disk (Inja resolves includes in the file system by default), and a large nested `{% for %}` loop can tie up the CPU.

## Fix
The template is a constant parsed once, and the note is passed as a value, so it is copied into the output and never parsed. The data contains only what the message prints, and file includes are switched off.
