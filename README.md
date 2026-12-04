# APIForge

![APIForge — project workflow](assets/overview.svg)

A small REST API demonstrating account authentication and resource-level authorization without external runtime dependencies.

## Quick start

Node.js 22.13+.

```sh
npm start
npm test
```

The local service listens on port 4000.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Service status |
| POST | /auth/register | Register an account |
| POST | /auth/login | Issue a one-hour bearer session |
| POST | /auth/logout | Revoke the current session |
| GET | /api/notes | List the caller's notes |
| POST | /api/notes | Create a note |
| DELETE | /api/notes/:id | Delete an owned note |

## Security boundaries

Passwords use asynchronous scrypt with unique salts. Session tokens are generated with cryptographic randomness; only their SHA-256 digests are persisted. Ownership checks are enforced in SQL. The API rejects oversized or malformed JSON, cross-site mutations, duplicate accounts and excessive authentication attempts.

## Example

```sh
curl -X POST http://127.0.0.1:4000/auth/register -H "Content-Type: application/json" -d '{"email":"demo@example.com","password":"demo-password-123"}'
```

Use the same credentials at /auth/login, then include the returned token in the Authorization bearer header.

## Limitations

Local portfolio implementation. Before production use: HTTPS, distributed throttling, email verification, operational monitoring and independent security review. No claim of a comprehensive security audit.
