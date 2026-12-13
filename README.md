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

Open the web client from the dashboard, sign in as **admin@aspire-idp.local / Admin123!** (dev seed), approve consent, hit **Call API**.

## Supported

- Flows: authorization code + PKCE (required), refresh token, client credentials, device authorization
- Endpoints: discovery, JWKS, authorize, token, userinfo, end-session, introspection, revocation, device, verify
- Explicit consent screen with stored permanent authorizations (consent asked once)
- `prompt=login|none|consent`, `max_age`
- Claims refreshed from the user store on every refresh (role changes propagate)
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

## Notes

- Aspire 17 deprecates `Aspire.AppHost.Sdk`/`AddProject<T>`; the AppHost uses `Microsoft.NET.Sdk` + `AddDotnetProject(path)`.
- Signing/encryption use OpenIddict **development certificates**. Use real certs outside Development.
- Migrations: `ConnectionStrings__identitydb=... dotnet ef migrations add <Name> -p src/AspireIdp.Identity -o Data/Migrations`.

## Ideas / next

External logins (GitHub/Microsoft), passkeys, admin UI for clients/users, email sender for confirmation/reset,
token exchange, PAR, DPoP, key rotation from Key Vault, integration tests with `Aspire.Hosting.Testing`.
