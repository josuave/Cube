using AspireIdp.Identity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspireIdp.Identity;

/// <summary>Applies migrations and seeds scopes, clients, roles and an admin user.</summary>
/// <remarks>
/// In Development, seeded clients are upserted on every start (Aspire ports and secrets change).
/// Elsewhere they are only created when missing, so edits made in the admin UI are never overwritten,
/// and clients without a configured secret are skipped instead of falling back to dev secrets.
/// </remarks>
public sealed class Seeder(IServiceProvider services, IConfiguration config, IHostEnvironment env, ILogger<Seeder> logger) : IHostedService
{
    public const string ApiScope = "api";
    public const string ApiResource = "resource_server";

    public async Task StartAsync(CancellationToken ct)
    {
        await using var scope = services.CreateAsyncScope();
        var sp = scope.ServiceProvider;

        var db = sp.GetRequiredService<ApplicationDbContext>();
        await db.Database.MigrateAsync(ct);

        await SeedScopesAsync(sp.GetRequiredService<IOpenIddictScopeManager>(), ct);
        await SeedClientsAsync(sp.GetRequiredService<IOpenIddictApplicationManager>(), ct);
        await SeedUsersAsync(sp.GetRequiredService<UserManager<ApplicationUser>>(),
                             sp.GetRequiredService<RoleManager<IdentityRole>>());
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;

    private static async Task SeedScopesAsync(IOpenIddictScopeManager manager, CancellationToken ct)
    {
        if (await manager.FindByNameAsync(ApiScope, ct) is null)
        {
            await manager.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = ApiScope,
                DisplayName = "Access the sample API",
                Description = "Call the sample API on your behalf.",
                Resources = { ApiResource }
            }, ct);
        }
    }

    private async Task SeedClientsAsync(IOpenIddictApplicationManager manager, CancellationToken ct)
    {
        // Interactive web app (confidential, authorization code + PKCE + refresh tokens).
        var webBaseUrl = config["Clients:Web:BaseUrl"]?.TrimEnd('/');
        var webSecret = config["Clients:Web:Secret"];
        if (!string.IsNullOrEmpty(webBaseUrl) && !string.IsNullOrEmpty(webSecret))
        {
            var web = new OpenIddictApplicationDescriptor
            {
                ClientId = "web",
                ClientSecret = webSecret,
                ClientType = ClientTypes.Confidential,
                ConsentType = ConsentTypes.Explicit,
                DisplayName = "Sample web client",
                RedirectUris = { new Uri($"{webBaseUrl}/signin-oidc") },
                PostLogoutRedirectUris = { new Uri($"{webBaseUrl}/signout-callback-oidc") },
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.EndSession,
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.Revocation,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + ApiScope
                },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange }
            };
            await UpsertAsync(manager, web, ct);
        }

        // Machine-to-machine client (client credentials).
        await UpsertAsync(manager, new OpenIddictApplicationDescriptor
        {
            ClientId = "m2m",
            ClientSecret = Secret("Clients:M2M:Secret", "m2m-dev-secret"),
            ClientType = ClientTypes.Confidential,
            DisplayName = "Machine-to-machine sample",
            Permissions =
            {
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.GrantTypes.ClientCredentials,
                Permissions.Prefixes.Scope + ApiScope
            }
        }, ct);

        // Public CLI/TV-style client (device authorization flow).
        await UpsertAsync(manager, new OpenIddictApplicationDescriptor
        {
            ClientId = "device",
            ClientType = ClientTypes.Public,
            ConsentType = ConsentTypes.Explicit,
            DisplayName = "Device flow sample",
            Permissions =
            {
                Permissions.Endpoints.DeviceAuthorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.GrantTypes.DeviceCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.Scopes.Email,
                Permissions.Scopes.Profile,
                Permissions.Scopes.Roles,
                Permissions.Prefixes.Scope + ApiScope
            }
        }, ct);

        // Resource server credentials for token introspection.
        await UpsertAsync(manager, new OpenIddictApplicationDescriptor
        {
            ClientId = ApiResource,
            ClientSecret = Secret("Clients:ResourceServer:Secret", "resource-server-dev-secret"),
            ClientType = ClientTypes.Confidential,
            Permissions = { Permissions.Endpoints.Introspection }
        }, ct);
    }

    /// <summary>Dev fallback secrets are only ever used in Development.</summary>
    private string? Secret(string key, string devDefault) =>
        config[key] is { Length: > 0 } value ? value : env.IsDevelopment() ? devDefault : null;

    private async Task UpsertAsync(IOpenIddictApplicationManager manager, OpenIddictApplicationDescriptor descriptor, CancellationToken ct)
    {
        if (descriptor.ClientType == ClientTypes.Confidential && string.IsNullOrEmpty(descriptor.ClientSecret))
        {
            logger.LogWarning("Skipping seed of client {ClientId}: no secret configured", descriptor.ClientId);
            return;
        }

        var existing = await manager.FindByClientIdAsync(descriptor.ClientId!, ct);
        if (existing is null)
        {
            await manager.CreateAsync(descriptor, ct);
            logger.LogInformation("Created client {ClientId}", descriptor.ClientId);
        }
        else if (env.IsDevelopment())
        {
            // Redirect URIs / secrets can change between runs (Aspire ports), so keep them in sync.
            await manager.UpdateAsync(existing, descriptor, ct);
        }
    }

    private async Task SeedUsersAsync(UserManager<ApplicationUser> users, RoleManager<IdentityRole> roles)
    {
        foreach (var role in new[] { "admin", "user" })
        {
            if (!await roles.RoleExistsAsync(role))
                await roles.CreateAsync(new IdentityRole(role));
        }

        var email = config["Seed:AdminEmail"];
        var password = config["Seed:AdminPassword"];
        if (string.IsNullOrEmpty(email) || string.IsNullOrEmpty(password)) return;

        if (await users.FindByEmailAsync(email) is null)
        {
            var admin = new ApplicationUser
            {
                UserName = email,
                Email = email,
                EmailConfirmed = true,
                GivenName = "Admin",
                FamilyName = "User"
            };
            var result = await users.CreateAsync(admin, password);
            if (!result.Succeeded)
            {
                logger.LogError("Failed to seed admin: {Errors}", string.Join("; ", result.Errors.Select(e => e.Description)));
                return;
            }
            await users.AddToRolesAsync(admin, ["admin", "user"]);
            logger.LogInformation("Seeded admin user {Email}", email);
        }
    }
}
