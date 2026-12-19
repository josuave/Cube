using System.Threading.RateLimiting;

namespace AspireIdp.Identity.Security;

public static class RateLimiting
{
    /// <summary>
    /// Per-IP fixed-window limits on the token/device endpoints and on Identity account form posts
    /// (login, register, 2FA, password reset) to slow down credential stuffing and brute force.
    /// Lockout (5 failures) still applies per account on top of this.
    /// </summary>
    public static IServiceCollection AddIdpRateLimiting(this IServiceCollection services, RateLimitOptions options) =>
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
            {
                if (!options.Enabled || !HttpMethods.IsPost(ctx.Request.Method))
                    return RateLimitPartition.GetNoLimiter("none");

                var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                var path = ctx.Request.Path;

                if (path.StartsWithSegments("/connect/token") || path.StartsWithSegments("/connect/device"))
                    return Fixed("token:" + ip, options.TokenRequestsPerMinute);

                if (path.StartsWithSegments("/Identity/Account"))
                    return Fixed("account:" + ip, options.AccountPostsPerMinute);

                return RateLimitPartition.GetNoLimiter("none");
            });
        });

    private static RateLimitPartition<string> Fixed(string key, int permits) =>
        RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = permits,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
}
