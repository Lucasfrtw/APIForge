# APIForge — Secure API starter

A dependency-free Node.js REST API prototype that demonstrates credential hashing, opaque expiring sessions and per-user resource isolation.

## Getting started
Node.js 22.13+.
```sh
npm start
npm test
```

The API listens on localhost:4000. Create a user with POST /auth/register (email and password), obtain an opaque bearer token from POST /auth/login, and pass it in Authorization: Bearer TOKEN to access /api/notes. POST /auth/logout revokes the session.

| Method | Route | Purpose |
| --- | --- | --- |
| POST | /auth/register | Create account |
| POST | /auth/login | Create session |
| POST | /auth/logout | Revoke session |
| GET | /api/notes | List own notes |
| POST | /api/notes | Create own note |
| DELETE | /api/notes/:id | Delete own note |

## Engineering choices
Asynchronous scrypt with random salts, timing-safe password comparison, SHA-256 token digests, one-hour expiration and parameterized SQLite queries. Resource ownership is enforced in SQL. A bounded in-memory per-IP login throttle illustrates abuse prevention.

## Scope
Independent, AI-assisted portfolio prototype. Local only, no production deployment. Production use requires HTTPS, distributed rate limits, email verification, session cleanup, monitoring and additional security review.
