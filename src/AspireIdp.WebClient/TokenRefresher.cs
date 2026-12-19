using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;

namespace AspireIdp.WebClient;

/// <summary>
/// Keeps the access token in the auth cookie fresh. The IdP rotates refresh tokens, so every
/// refresh returns a new refresh token that must replace the old one (the old one is now redeemed).
/// </summary>
public static class TokenRefresher
{
    private static readonly TimeSpan RefreshBefore = TimeSpan.FromMinutes(1);

    public static async Task ValidatePrincipalAsync(CookieValidatePrincipalContext ctx)
    {
        var expiresAt = ctx.Properties.GetTokenValue("expires_at");
        var refreshToken = ctx.Properties.GetTokenValue("refresh_token");
        if (expiresAt is null || refreshToken is null ||
            DateTimeOffset.Parse(expiresAt, CultureInfo.InvariantCulture) - RefreshBefore > DateTimeOffset.UtcNow)
        {
            return;
        }

        var oidc = ctx.HttpContext.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OpenIdConnectDefaults.AuthenticationScheme);
        var config = await oidc.ConfigurationManager!.GetConfigurationAsync(ctx.HttpContext.RequestAborted);

        using var response = await oidc.Backchannel.PostAsync(config.TokenEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = oidc.ClientId!,
            ["client_secret"] = oidc.ClientSecret!,
        }), ctx.HttpContext.RequestAborted);

        if (!response.IsSuccessStatusCode)
        {
            // Revoked, expired, replayed or the user's credentials changed: force a fresh sign-in.
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return;
        }

        using var json = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ctx.HttpContext.RequestAborted));
        var root = json.RootElement;
        ctx.Properties.UpdateTokenValue("access_token", root.GetProperty("access_token").GetString()!);
        if (root.TryGetProperty("refresh_token", out var rt))
            ctx.Properties.UpdateTokenValue("refresh_token", rt.GetString()!);
        if (root.TryGetProperty("id_token", out var idt) && ctx.Properties.GetTokenValue("id_token") is not null)
            ctx.Properties.UpdateTokenValue("id_token", idt.GetString()!);
        var expiresIn = root.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 300;
        ctx.Properties.UpdateTokenValue("expires_at",
            DateTimeOffset.UtcNow.AddSeconds(expiresIn).ToString("o", CultureInfo.InvariantCulture));
        ctx.ShouldRenew = true;
    }

    /// <summary>Revokes the refresh token at the IdP so it can't be used after logout.</summary>
    public static async Task RevokeAsync(HttpContext http)
    {
        var refreshToken = await http.GetTokenAsync("refresh_token");
        if (refreshToken is null) return;

        var oidc = http.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OpenIdConnectDefaults.AuthenticationScheme);
        var config = await oidc.ConfigurationManager!.GetConfigurationAsync(http.RequestAborted);
        var endpoint = config.AdditionalData.TryGetValue("revocation_endpoint", out var e) ? e?.ToString() : null;
        if (endpoint is null) return;

        using var _ = await oidc.Backchannel.PostAsync(endpoint, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = refreshToken,
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = oidc.ClientId!,
            ["client_secret"] = oidc.ClientSecret!,
        }), http.RequestAborted);
    }
}
