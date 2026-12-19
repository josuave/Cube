namespace AspireIdp.Identity.Security;

public static class SecurityHeaders
{
    /// <summary>
    /// Anti-clickjacking and basic browser hardening. A script-src policy is deliberately left out:
    /// OpenIddict's form_post responses and the Identity UI use inline scripts.
    /// </summary>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app) => app.Use(async (ctx, next) =>
    {
        ctx.Response.OnStarting(() =>
        {
            var h = ctx.Response.Headers;
            h.XContentTypeOptions = "nosniff";
            h.XFrameOptions = "DENY";
            h["Referrer-Policy"] = "strict-origin-when-cross-origin";
            h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";
            h["Cross-Origin-Opener-Policy"] = "same-origin";
            h.ContentSecurityPolicy = "frame-ancestors 'none'; base-uri 'self'; object-src 'none'";
            return Task.CompletedTask;
        });
        await next();
    });
}
