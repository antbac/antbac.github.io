<!--
  Sources:
  https://cwe.mitre.org/data/definitions/636.html (Not Failing Securely; member of the OWASP Top Ten 2025 category A10)
  https://github.com/OWASP/Top10/blob/master/2025/docs/en/A10_2025-Mishandling_of_Exceptional_Conditions.md (new category in 2025: handle errors where they occur, roll back completely and fail closed, add a global handler as a backstop)
  https://docs.openssl.org/3.0/man3/EVP_DigestVerifyInit/ (EVP_DigestVerify returns 1 for success; any other value is a failure, 0 for a signature that doesn't match and other values for more serious errors)
  https://nvd.nist.gov/vuln/detail/CVE-2008-5077 and https://bugzilla.redhat.com/show_bug.cgi?id=476671 (OpenSSL up to 0.9.8i misread the return value of EVP_VerifyFinal, so a malformed DSA or ECDSA signature was treated as good; confirmed through search results)
  Checked by running the examples (Dec 2026): Flask, Express with PGlite (PostgreSQL), Spring Security's NimbusJwtDecoder and JwtAuthenticationProvider, ASP.NET Core 8, Go, and C++ with OpenSSL 3.0.13, where a 4-byte junk signature gives -1 for an ECDSA P-256 key and 0 for an RSA key.
  Sources for the incidents in Impact:
  https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-074a (FBI/CISA advisory of 15 March 2022: guessed password, inactive account, own device enrolled in Duo, PrintNightmare, hosts file on a domain controller pointed Duo at localhost, "fail open" default of Duo for Windows, not exclusive to Duo; cloud storage and email reached. Confirmed through search results, as the page could not be opened from the build environment)
  https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-2v5f-5r6w-p67r (CVE-2026-45781, fixed in 1.7.9; confirmed through search results. The comment quoted in Impact was read in the source of v1.7.8, internal/validators/registries/oci.go, and the fix in v1.7.9)
  https://nvd.nist.gov/vuln/detail/CVE-2026-150705 (goshs 2.1.1 to 2.1.9: bulk download ignores a .goshs access file that is unreadable or malformed; read in the CVE record and in the source of v2.1.9: bulkDownload in httpserver/updown.go skips the check when findEffectiveACL returns an error, while doDir and doFile in handler.go use the deny-all rule it returns with the error)
  Sources for the C++ and Java examples:
  https://docs.openssl.org/3.0/man3/SSL_get_verify_result/ (X509_V_OK on success; its value, 0, was checked by running)
  https://redis.io/docs/latest/operate/oss_and_stack/management/replication/ (failover comes from Sentinel or Cluster, not from replication alone; confirmed through search results)
  https://github.com/spring-projects/spring-security/blob/6.0.0/web/src/main/java/org/springframework/security/web/authentication/AuthenticationEntryPointFailureHandler.java (rethrows AuthenticationServiceException by default since 6.0, hence the 500; false in 5.8)
-->
# CWE-636
order: 53
name: Not Failing Securely ('Failing Open')
short: Failing Open
category: Access Control

## Summary
A nightclub has a doorman with a guest list on a tablet. At eleven the tablet's battery dies. He can now do one of two things: stop letting people in until it works again, or wave everybody through because the queue is getting long. The first is called *failing closed*, the second *failing open*. If he picks the second, nobody needs to forge an invitation any more. They only need the battery to run out.

Security checks in software have the same problem. We think of them as having two results, *yes* and *no*, but there is always a third: **"I couldn't find out."** The database is down, the request timed out, the input made the parser throw. Code that treats this third result like a *yes* fails open. It is easy to write by accident, with a `catch` block that logs the error and carries on. It is also written on purpose, by someone who doesn't want an outage to annoy customers.

Walk-through: a bank asks for a six-digit code before each transfer, and a separate service checks the code. If that service doesn't answer properly, the bank's code logs a warning and lets the transfer through. Mallory has stolen Alice's password, but not her phone. She types a wrong code: refused. She types wrong codes as fast as she can, and after twenty of them the code service protects itself against guessing and answers `429 Too Many Requests`. The bank's code sees an error, not a "no", and skips the check. Mallory's twenty-first code is wrong too, but the money leaves the account.

Notice that nothing was cracked. The check was correct, and so was the rate limit. Mallory simply **caused the error**, and that is the point to remember: a failure is not just bad luck. Attackers can often produce one when they want it, with a flood of requests, an oversized or malformed value, or a blocked connection. When they can't, they can wait for your next outage.

Failing closed has a price: when the check is down, honest users are stopped as well. For most security checks that is the right trade. Sometimes it isn't. The electric lock on a fire exit *should* open when the power fails, because lives matter more than the stockroom. Make that choice deliberately, for each check, and write it down. Don't leave it to a `catch` block.

## Impact
Whatever the check was guarding is unguarded for as long as the error lasts: logins without the second factor, other people's files, unsigned updates. It is hard to spot, too. In normal use the check works, the tests pass, and the only trace is a warning among many others in the log.

In March 2022 the FBI and CISA described how Russian state-sponsored attackers got around multi-factor authentication at a non-governmental organization. They had guessed the password of a forgotten account and enrolled their own device for it. After making themselves administrator through the "PrintNightmare" bug in Windows, they edited the `hosts` file on a domain controller, so that the name of the **Duo** MFA server pointed to the machine itself. Windows could no longer reach the MFA service, and Duo's Windows login was set by default to let users in when that happened. MFA was now off for every active account in the domain, and the attackers went on to the organization's cloud storage and email. The advisory stresses that any MFA product can be set up to fail open, not just this one.

It is still happening. The **MCP Registry**, a public directory of tools for AI assistants, checks that a publisher really owns the container image they register. When the image host answered `429`, the check was skipped, so a publisher could claim an image that wasn't theirs (CVE-2026-45781, fixed in 1.7.9). A comment in the code said: "This is intentional: we prioritize UX over strict validation during high traffic". And in the file server **goshs**, bulk download ignored a folder's access rules if the rules file couldn't be read, so after one typo in that file anyone could download the folder as a ZIP, although opening it in the normal way was refused (CVE-2026-150705).

## Prevention
- Treat "I couldn't find out" as "no". Only an explicit, successful *yes* may open the door, and every other path, including timeouts, exceptions and unexpected values, must refuse.
- Start from "denied": write `allowed = false` and change it in one place, after the check has succeeded. Then a forgotten path is annoying instead of dangerous.
- Make sure a `catch` block around a security check *leaves* the function, by returning a refusal or rethrowing. If it only logs, the program continues as if the check had passed. Often the best fix is to delete the `catch` and let a global error handler answer with a `500`.
- Be careful with checks where the dangerous answer is "no", such as `isRevoked()`, `isBlocked()` or `hasVirus()`. There, returning `false` on an error means "let them in".
- Compare return codes with the documented success value, and look it up for each function. Several OpenSSL functions return `1` for yes, `0` for no and a negative number for an error, and in C a negative number counts as true. Many other C functions do the opposite and return `0` for success.
- Tell the difference between "refused" and "unavailable" in the response, such as `403` and `503`. Honest users then know to try again, and you can see an outage in your monitoring. Neither lets the request through.
- Reduce the pressure to fail open: use short timeouts, a limited number of retries, and a second instance of the service that does the check. If people must get in during an outage, build a separate emergency procedure with named people, a time limit and an audit log.
- Look up what the products you buy do when they can't reach their server. MFA agents, web application firewalls, API gateways and virus scanners often have a setting for it, sometimes with "allow" as the default.
- Test the failure, not just the refusal: in an automated test, make the dependency time out, return `429` and `500`, and send garbage. The protected action must not happen in any of them. Raise an alarm when a security check starts failing in production.

## Quiz
Q: What does it mean that a security check "fails open"?
- [ ] It shows too much detail in its error messages
- [ ] It refuses everybody, including honest users, when something breaks
- [x] It lets the request through when the check itself can't be completed
- [ ] It gives the wrong answer for some users even when everything works
> Failing open is about the third result, "I couldn't find out", being handled like a "yes". Refusing everybody is the opposite, failing closed. Talkative error messages and wrong rules are real problems too, but different ones.

Q: A colleague says: "The MFA service is down for maybe ten minutes a year. Letting people in without a code during those ten minutes is an acceptable risk." What is the best objection?
- [x] An attacker may be able to cause the failure, so it can last exactly as long as they need
- [ ] Ten minutes a year is too much downtime for a security service
- [ ] Users would notice that no code was asked for and complain
- [ ] There is none, because the password still protects the account
> The ten minutes only count accidents. If wrong guesses trigger a rate limit, or a changed `hosts` file cuts the connection, the attacker decides when the "outage" starts. And MFA exists precisely for the case where the password has already been stolen.

Q: `isRevoked(token)` asks a cache whether a token has been cancelled. The cache can't be reached. Which behaviour is safe?
- [ ] Return `false`, because there is no proof that the token was cancelled
- [ ] Log the error and return `false`, so that somebody can look into it later
- [ ] Return `null`, so that the caller's `if (isRevoked(token))` can decide
- [x] Throw an error, so that the request is refused
> Here `false` means "this token is fine", so returning it opens the door, with or without a log line. `null` leaves the decision to chance: in JavaScript, for example, it counts as false. An error stops the request and doesn't claim to know something the code doesn't know.

Q: A check looks like this: `try { checkAccess(user, file); } catch (e) { log(e); } sendFile(file);`. `checkAccess` throws when access is denied. What happens to a user without access?
- [ ] They get an error page, because an exception always stops the request
- [x] They get the file, because the program continues after the `catch` block
- [ ] They get the file only if logging fails as well
- [ ] They get an empty response, because `file` is cleared by the exception
> A caught exception is over. Once the `catch` block ends, the next line runs, and that is `sendFile`. This version is even worse than usual, because it treats an ordinary "no" like an outage and swallows both. Move `sendFile` into the `try` block, or leave the function inside the `catch`.

Q: Which test is most likely to find a check that fails open?
- [ ] Log in with the right password and code, and expect success
- [ ] Log in with a wrong code, and expect a refusal
- [x] Make the code service time out, log in with a wrong code, and expect a refusal
- [ ] Send a thousand correct logins at once, and measure the response time
> The first two test "yes" and "no", which usually work. Only the third one produces "I couldn't find out", the case nobody tried. It is easy to automate: replace the service with a stub that never answers, or that returns `429`.
