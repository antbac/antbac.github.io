# CWE-770
order: 25
name: Allocation of Resources Without Limits or Throttling
short: Unlimited Resource Allocation
category: Info & Resources

## Summary
The application allocates memory, threads, file handles, connections or work based on user input with no upper bound or rate limit.

## Impact
Denial of service: memory exhaustion, thread starvation, huge bills on metered infrastructure, brute-force attacks enabled by missing throttling.

## Prevention
- Cap sizes: request body size, page size, upload size, number of items, string length.
- Rate-limit expensive or sensitive operations (login, password reset, search).
- Use bounded queues/pools and timeouts.
- Stream large data instead of loading it all into memory.

## Quiz
Q: `GET /items?limit=100000000` makes the server build a huge list. Fix?
- [x] Clamp `limit` to a maximum (e.g. 100) and paginate
- [ ] Add more RAM
> Every user-influenced size needs an upper bound.

Q: Which of these is also CWE-770?
- [x] A login endpoint with no rate limit, enabling unlimited password guessing
- [ ] Using HTTPS
> Missing throttling of a resource (attempts) is in scope too.
