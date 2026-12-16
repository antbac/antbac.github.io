<!--
  The lesson categories. Every `category:` in a lesson.md must be one of the "## " headings below
  (exact spelling); the build fails otherwise, so a typo can't create a stray filter chip.
  The paragraph under each heading is the hint shown when a learner presses "Hint" in Spot the bug.
  Hints are shown as plain text (no Markdown). The order of the filter chips on the home page comes
  from the lesson order, not from this file.
-->

## Injection
Follow the user input. Where does it get glued into something another interpreter parses (HTML, SQL, a shell, code)?

## Access Control
Ask: who is allowed to do this? Now find where the code checks that — or trusts something it shouldn't.

## Memory Safety
Look for a write, read, copy or free whose size, index or lifetime isn't proven safe.

## Web & Requests
Think about what an attacker's website or URL could make this server or browser do on their behalf.

## Files & Data
Find where untrusted data decides a file, a type, or what gets constructed.

## Credentials & Secrets
Look for a password, key or token that lives in the code itself. Who else can read this file, this repo, or this binary?

## Info & Resources
What gets sent back to the client — or how much does the server do — that nobody bounded?

## Cryptography
Find the check the crypto depends on (certificate, hostname, signature, key), or the primitive doing the work. Is it really enforced, and strong enough for this job, or switched off "just for now"?

## Concurrency
Find the check and the action that depends on it. What happens if twenty requests (or another process) run between those two lines at the same moment?

## Arithmetic
Find the arithmetic on a number the user controls. What is the largest value it can reach, and does the type still hold the result, or does it wrap round to something small or negative?
