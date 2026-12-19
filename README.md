# Aspire IdP

Experimental, full-featured OpenID Connect / OAuth 2.0 identity provider on **.NET 11**, orchestrated with **Aspire 17**.

| Project | What it is |
|---|---|
| `AspireIdp.AppHost` | Aspire AppHost: Postgres (+ pgAdmin), IdP, API, web client, shared secrets as parameters |
| `AspireIdp.Identity` | The IdP: ASP.NET Core Identity (UI, 2FA, lockout, roles) + OpenIddict 7.10 server, EF Core/Postgres |
| `AspireIdp.Api` | Protected resource server (OpenIddict validation via introspection, scope + role policies) |
| `AspireIdp.WebClient` | Sample Razor Pages app: OIDC code + PKCE, refresh tokens, calls API via service discovery |
| `AspireIdp.ServiceDefaults` | OpenTelemetry, health checks, resilience, service discovery |

## Run

Prereqs: .NET 11 SDK, Docker, trusted dev cert (`dotnet dev-certs https --trust`).

```bash
dotnet run --project src/AspireIdp.AppHost
```

Open the web client from the dashboard, sign in as **admin@aspire-idp.local / AspireAdmin123!** (dev seed; an existing database keeps the old `Admin123!`), approve consent, hit **Call API**.

## Supported

- Flows: authorization code + PKCE (required), refresh token, client credentials, device authorization
- Endpoints: discovery, JWKS, authorize, token, userinfo, end-session, introspection, revocation, device, verify
- Consent screen: human-readable scopes, granular (untick optional scopes), "remember my decision" (permanent vs one-off)
- **Connected apps** page (`/Apps`): users see and revoke what they've granted
- **Admin UI** (`/Admin`, `admin` role, 2FA required outside Development): clients (create/edit, redirect URI validation, secret rotation shown once, delete), scopes, users (lock/unlock, admin role, sign out everywhere)
- `prompt=login|none|consent`, `max_age`
- Claims refreshed from the user store on every refresh (role changes propagate)
- Rotating single-use refresh tokens; replaying a redeemed one revokes the whole chain. Password change / 2FA reset / admin sign-out invalidates outstanding refresh tokens (security stamp check)
- Web client refreshes access tokens before expiry and revokes its refresh token on logout
- Expired token/authorization pruning (OpenIddict + Quartz)
- Identity UI: register, login, manage account, 2FA (TOTP), lockout

## Seeded clients

| client_id | type | grants |
|---|---|---|
| `web` | confidential | code + PKCE, refresh |
| `m2m` | confidential (`m2m-dev-secret`) | client_credentials |
| `device` | public | device_code, refresh |
| `resource_server` | confidential | introspection (used by the API) |

```bash
curl -k https://localhost:7100/connect/token -d grant_type=client_credentials \
  -d client_id=m2m -d client_secret=m2m-dev-secret -d scope=api
```

## Production hardening

| Setting | Default | Notes |
|---|---|---|
| `Certificates:Signing[]`, `Certificates:Encryption[]` | dev certs in Development, **required** elsewhere | Each entry: `Path`+`Password` (PFX), `Base64`+`Password`, or `Thumbprint` (+`StoreName`/`StoreLocation`). List several to rotate: newest valid one is used, all are published in JWKS. |
| `Tokens:AccessTokenLifetime` / `IdentityTokenLifetime` | 15 min | |
| `Tokens:RefreshTokenLifetime` | 14 days | |
| `Tokens:RefreshTokenReuseLeeway` | 15 s | Window for concurrent refreshes before reuse counts as theft |
| `Tokens:AuthorizationCodeLifetime` | 2 min | |
| `RateLimiting:TokenRequestsPerMinute` / `AccountPostsPerMinute` | 60 / 10 per IP | Token + device endpoints / Identity account form posts. `RateLimiting:Enabled=false` to turn off |
| `Admin:RequireTwoFactor` | true (false in Development) | Admin UI needs a 2FA sign-in |
| `Identity:Issuer` | request host | Pin the issuer URL |
| `ReverseProxy:Enabled` | false | Trust `X-Forwarded-*` behind an ingress |

Generate a signing + encryption pair (RSA 3072, 2 years):

```bash
dotnet run --project src/AspireIdp.Identity -- generate-certs ./certs
# then e.g. Certificates__Signing__0__Path=/certs/signing-YYYYMMDD.pfx Certificates__Signing__0__Password=...
```

Also on by default: Data Protection keys stored in Postgres (cookies survive restarts, work across replicas), `__Host-` cookies (Secure, HttpOnly, SameSite=Lax), 12-char passwords, 15-min lockout after 5 failures,
`X-Frame-Options: DENY` / `frame-ancestors 'none'` (consent clickjacking), nosniff, referrer and permissions policies, SRI on the Bootstrap CDN link, HSTS outside Development.
Outside Development, seeded clients are created only if missing (admin UI edits are kept) and dev fallback secrets are never used.

## Notes

- Aspire 17 deprecates `Aspire.AppHost.Sdk`/`AddProject<T>`; the AppHost uses `Microsoft.NET.Sdk` + `AddDotnetProject(path)`.
- In Development, seeded clients are re-synced on every start, so admin UI edits to `web`/`m2m`/`device`/`resource_server` are overwritten there. Create your own clients for experiments.
- Migrations: `ConnectionStrings__identitydb=... dotnet ef migrations add <Name> -p src/AspireIdp.Identity -o Data/Migrations`.

## Ideas / next

External logins (GitHub/Microsoft), passkeys, email sender for confirmation/reset,
token exchange, PAR, DPoP, Key Vault cert provider, integration tests with `Aspire.Hosting.Testing`.
