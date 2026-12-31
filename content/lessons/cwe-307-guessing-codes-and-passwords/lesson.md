<!--
  Sources:
  https://cwe.mitre.org/data/definitions/307.html (Improper Restriction of Excessive Authentication Attempts)
  https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Authentication_Cheat_Sheet.md (opened; count failures per account rather than per source IP; lockout must not become a way to lock others out; definitions of brute force, credential stuffing and password spraying)
  https://github.com/usnistgov/800-63-3/blob/nist-pages/sp800-63b/sec5_authenticators.md (opened; SP 800-63B section 5.2.2: at most 100 consecutive failed attempts per account; section 5.1.3.2: codes with less than 64 bits of entropy need rate limiting, are valid for at most 10 minutes and are accepted once; section 5.1.3.1: email SHALL NOT be used for out-of-band authentication. The successor, SP 800-63B-4 section 3.2.2, keeps the limit of 100 according to secondary sources)
  https://github.com/dotnet/aspnetcore/blob/main/src/Identity/Core/src/SignInManager.cs, .../Extensions.Core/src/LockoutOptions.cs and .../UI/src/Areas/Identity/Pages/V5/Account/Login.cshtml.cs (opened; lockoutOnFailure, 5 failures and 5 minutes by default, the default login page passes false; CheckPasswordSignInCoreAsync checks the password before AccessFailedAsync counts, and ResetAccessFailedCountAsync returns success without a database write when the count it read was 0, so parallel guesses are not held to five)
  Sources for the incidents in Impact:
  https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/8xxx/CVE-2026-8760.json and .../2024/11xxx/CVE-2024-11178.json (opened; WordPress plugin "Login with OTP": limit only on the branch that creates codes, no expiry, 900,000 values. Secondary sources disagree on whether a fixed version exists, so the lesson doesn't claim one)
  https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/85xxx/CVE-2026-85237.json (opened; MISP up to 2.5.45: unlimited guesses at the emailed code, several sessions against the same code; the fix also cancels the code)
  Confirmed through search results only, as the pages could not be opened from the build environment:
  https://www.oasis.security/blog/oasis-security-research-team-discovers-microsoft-azure-mfa-bypass, https://www.securityweek.com/microsoft-mfa-bypassed-via-authquake-attack/ and https://www.descope.com/blog/post/authquake-mfa-bypass (AuthQuake: 10 failures per session, codes valid for about 3 minutes, about 50% within 70 minutes, no alert to the user, reported June 2024, permanent fix 9 October 2024, new limit lasts about half a day)
  https://www.mdsec.co.uk/2015/03/apple-ios-hardware-assisted-screenlock-bruteforce/ (IP Box: power cut before the failed attempt reached flash memory, about 40 seconds per PIN, up to about 111 hours for four digits; used in the C++ example)
  Arithmetic: 500 guesses/s for 10 minutes = 300,000 of 1,000,000 codes = 30%; 1 - 0.7^3 = 66%. 10 guesses a day with 3 valid codes at a time: 1 - (1 - 3/1,000,000)^3650 = 1.1% a year. 960 a day (10 per 15 minutes): 65% a year. Fresh codes with 5 guesses each: 50% after about 139,000 codes.
  Checked by running (Dec 2026), vulnerable and secure: Flask + sqlite3, Express 5 + node-redis 6 against Redis 7.0 (50 parallel guesses in separate sessions), C++ with a stubbed flash and simulated power cuts. Go (stubbed limiter) and Java (Spring 6.2) were only compiled. The C# example was not compiled; its API and defaults were checked against the source.
-->
# CWE-307
order: 55
name: Improper Restriction of Excessive Authentication Attempts
short: Guessing Codes and Passwords
category: Access Control

## Summary
A bicycle lock with four number wheels has 10,000 combinations. That is plenty while you're in the shop for five minutes. It's nothing if the thief can take the bicycle home and turn the wheels all winter. The lock is the same in both cases. What protects you is how many tries the thief gets.

Passwords, PINs and one-time codes work the same way. A six-digit code has only a million possible values, so it's safe *only* if somebody counts the wrong guesses and stops them. If the server happily answers "wrong, try again" for ever, guessing the code is just a matter of patience, and scripts are very patient.

Walk-through: a shop lets customers log in with a six-digit code sent by email, valid for 10 minutes. Mallory types Alice's address and asks for a code. She can't read Alice's email, but she doesn't need to. Her script sends `000000`, `000001`, `000002` and so on, 500 guesses per second. In 10 minutes that is 300,000 guesses, a 30% chance of hitting the right one. If it fails, she asks for a new code and starts again. After three rounds her chance is about 66%. Alice only sees three emails she didn't ask for.

So the team adds a limit, and this is where it gets interesting, because a limit can be there and still not work. The counter may live **in the session**, and Mallory simply starts a new session. It may count **per IP address**, and she uses a thousand addresses, or invents them in a header. It may guard the page that *sends* codes, but not the one that *checks* them. Or it may be written down **after** the check, so that a hundred guesses sent at the same moment all see "0 failures so far".

The rule that covers all of these: count against **the thing being guessed** (the account, or the code itself), in a place the attacker can't reset, and count **before** you compare.

## Impact
Whoever guesses the code *is* the user, as far as the system can tell: they read the messages, spend the money, and change the email address so that the real owner can't get back in. If the account belongs to an administrator, they get the whole site.

A real case: in 2024, researchers at Oasis Security looked at the six-digit codes that protect **Microsoft** accounts after the password. Each login session allowed 10 wrong codes. But nothing limited the number of sessions, so somebody who already had the password could open many at once and guess in all of them. Each code was also accepted for about three minutes rather than 30 seconds, which gave more time per code. The researchers had about a 50% chance of getting in within 70 minutes, and the account's owner received no warning. They called it **AuthQuake**. Microsoft's permanent fix came in October 2024: a stricter limit that, once reached, lasts about half a day.

Putting the limit in the wrong place is common. The WordPress plugin **Login with OTP** had no limit at all (CVE-2024-11178). The fix added one, but only to the part of the code that *creates* codes; the part that *checks* them never looked at it. The codes didn't expire either, so anybody could keep guessing their way into any account, administrators included, and in 2026 the plugin needed a second CVE (CVE-2026-8760). The same year **MISP**, a platform where security teams share information about attacks, fixed a login step that accepted unlimited guesses at the code it emails after the password (CVE-2026-85237).

## Prevention
- Count failed attempts **per account** (or per code), in storage that all your servers share. Never count only in the session, a cookie or a header, because the client can throw those away or make them up.
- Count first, compare second, in one atomic step such as `UPDATE ... SET attempts = attempts + 1 WHERE attempts < 5` or Redis `INCR`, and refuse the guess if no row was updated or the new number is above the limit. If you read the counter, compare the code and then save, parallel requests slip through between the steps.
- Give each code a handful of tries, a short life (10 minutes at most) and a single use. When the tries are used up, cancel the code. Emailed codes are common, but the US guideline NIST SP 800-63B doesn't accept email as a channel for login codes, because reading someone's email doesn't prove you hold a particular device.
- Limit how many new codes can be requested as well. With five tries per code but unlimited codes, the attacker still gets unlimited tries.
- Do the sum: *guesses per day × codes valid at the same time ÷ possible codes*. "10 tries per 15 minutes" sounds strict, but it is 960 a day, and with three valid codes at a time a patient attacker has about a 65% chance within a year. With 10 a day it is about 1%.
- Add a second counter per IP address and an alarm for the whole site. Per-account limits don't notice **password spraying**, where one common password is tried once on every account.
- Remember that a lock can be used against its owner: anybody who knows Alice's address can fail on purpose to keep her out. Prefer temporary limits to permanent locks, and offer another way in, such as a passkey. After a *correct* password you can be stricter, because few strangers get that far.
- Tell the user about repeated wrong codes. If the password was right and the code was wrong ten times, somebody else has the password.
- Use what your framework already has (ASP.NET Core Identity lockout, for example) and check that it is switched on. Prefer passkeys where you can: there is no short code to guess.
- Test it: write a test that sends wrong guesses until it is refused, then sends the *correct* one and expects a refusal. Repeat it with a new session for every guess.

## Quiz
Q: A login page allows 10 wrong codes and keeps the count in the session. Mallory already knows Alice's password. How does she get more than 10 tries?
- [ ] She can't, because session data is stored on the server
- [ ] She has to steal Alice's session cookie first
- [x] She logs in again with the password and gets a new session with the count at 0
- [ ] She waits until the session expires, which takes hours
> It is true that she can't *edit* the count on the server, but she doesn't have to: she can leave it behind. Each new session starts at 0, and she can use hundreds at once. This is how the attack on Microsoft's codes worked. The counter must belong to Alice's account.

Q: Emailed login codes have six digits, are valid for 10 minutes and allow five wrong tries each. Anybody can request a new code as often as they like. What is the problem?
- [x] Each new code brings five new tries, so the total is unlimited
- [ ] Six digits are too few, whatever the limit is
- [ ] Ten minutes is too short for real users
- [ ] Nothing: five tries out of a million is safe
> Five in a million is a tiny chance *once*. Mallory's script repeats it, and after about 139,000 codes it has a 50% chance. Limit how often a code can be requested, and count wrong guesses per account across codes. With a firm limit on the total, six digits are fine.

Q: A server reads the failure count, refuses if it is 5 or more, compares the code, and then saves the count plus one. Mallory sends 200 different guesses at the same moment. What can happen?
- [ ] The database puts the requests in a queue, so only five are checked
- [ ] The count jumps to 200 and the account is locked before any guess is checked
- [ ] Only the first guess is checked, because the others are duplicates
- [x] Many of the guesses are checked, because they all read the count before anyone has saved it
> Every request asks "how many failures so far?", hears "0" and goes ahead. The database makes each single statement safe, not the pause between two of them. Increase the count and test it in one statement, before the comparison.

Q: Which counter best stops an attacker who guesses Alice's password from 5,000 different IP addresses?
- [ ] Failed logins per IP address
- [x] Failed logins per account
- [ ] Failed logins per session
- [ ] Failed logins per browser, read from `User-Agent`
> With 5,000 addresses, each one only needs a few guesses and stays under a limit per address. Sessions and the `User-Agent` header are chosen by the client. The one thing the attacker can't change is the target: every guess is about Alice. A limit per address is still useful *next to* it, against someone who tries one password on many accounts.

Q: A teammate suggests: "After five wrong passwords, lock the account until support unlocks it by hand." What is the main drawback?
- [ ] Attackers can still guess five times, so it has no effect
- [ ] It only works if passwords are stored with bcrypt
- [ ] It makes wrong passwords easier to guess
- [x] Anybody who knows a user's email address can lock that user out whenever they like
> Five guesses at a decent password are harmless, so the lock does stop guessing. But it hands strangers an off switch: one script can lock every customer out on the busiest day of the year. Temporary limits, another way to log in and an extra limit per IP address protect the account without that side effect.
