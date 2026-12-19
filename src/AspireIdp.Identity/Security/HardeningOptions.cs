namespace AspireIdp.Identity.Security;

/// <summary>Token lifetimes. Bound from the <c>Tokens</c> config section.</summary>
public sealed class TokenLifetimeOptions
{
    public const string Section = "Tokens";

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);
    public TimeSpan IdentityTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);
    public TimeSpan AuthorizationCodeLifetime { get; set; } = TimeSpan.FromMinutes(2);
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// Refresh tokens are single use (rotated on every refresh). A redeemed refresh token presented
    /// again after this window is treated as theft: the whole authorization and its tokens are revoked.
    /// </summary>
    public TimeSpan RefreshTokenReuseLeeway { get; set; } = TimeSpan.FromSeconds(15);
}

/// <summary>Bound from the <c>RateLimiting</c> config section. Limits are per client IP per minute.</summary>
public sealed class RateLimitOptions
{
    public const string Section = "RateLimiting";

    public bool Enabled { get; set; } = true;
    public int TokenRequestsPerMinute { get; set; } = 60;
    public int AccountPostsPerMinute { get; set; } = 10;
}

/// <summary>Bound from the <c>Admin</c> config section.</summary>
public sealed class AdminOptions
{
    public const string Section = "Admin";

    /// <summary>Require the admin to have signed in with 2FA to use the admin UI.</summary>
    public bool RequireTwoFactor { get; set; } = true;
}
