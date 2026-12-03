# CWE-502
order: 15
name: Deserialization of Untrusted Data
short: Insecure Deserialization
category: Files & Data

## Summary
The application deserializes attacker-controlled data with a format that can instantiate arbitrary types (pickle, Java serialization, BinaryFormatter, YAML with tags). Object construction and "magic" methods run attacker-chosen code paths ("gadget chains").

## Impact
Usually remote code execution, sometimes reachable without logging in. Even without a usable gadget chain, attackers can tamper with the restored objects (for example, role or price fields) or exhaust memory and CPU with deeply nested or oversized object graphs.

## Prevention
- Don't deserialize untrusted data with native object serializers — use data-only formats like JSON into explicit DTOs.
- If a polymorphic serializer is required, use strict type allow-lists.
- Sign (HMAC) serialized data you round-trip through clients, and verify before parsing. Signing only stops tampering while the key stays secret: in 2025 Microsoft reported attackers using over 3,000 publicly disclosed ASP.NET machine keys to forge ViewState and run code. So pair signing with a data-only format; don't rely on it to make a native serializer safe.
- Use safe loaders (`yaml.safe_load`; Jackson without default typing and without class-name type ids such as `@JsonTypeInfo(use = Id.CLASS)`).

## Quiz
Q: Which Python call is dangerous on untrusted input?
- [x] pickle.loads(data)
- [ ] json.loads(data)
> A pickle stream can tell the unpickler to import and call any function (such as `os.system`) with arguments of the attacker's choice. Attackers usually build such payloads with a class whose `__reduce__` returns that function and its arguments; the victim doesn't need that class. JSON only produces plain data (dicts, lists, strings, numbers).

Q: Why can merely *loading* an object lead to code execution?
- [x] Deserializers call constructors/magic methods that attackers can chain together (gadgets)
- [ ] They can't — code only runs when you call methods afterwards
> Gadget chains abuse code that runs automatically during deserialization.
