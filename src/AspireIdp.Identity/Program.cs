using AspireIdp.Identity;
using AspireIdp.Identity.Data;
using AspireIdp.Identity.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Quartz;
using static OpenIddict.Abstractions.OpenIddictConstants;

if (args is ["generate-certs", ..])
{
    return CertificateLoader.GenerateCommand(args);
}

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

var config = builder.Configuration;
var isDev = builder.Environment.IsDevelopment();
var tokenOptions = config.GetSection(TokenLifetimeOptions.Section).Get<TokenLifetimeOptions>() ?? new();
var certOptions = config.GetSection(CertificateOptions.Section).Get<CertificateOptions>() ?? new();
var rateLimitOptions = config.GetSection(RateLimitOptions.Section).Get<RateLimitOptions>() ?? new();
var adminOptions = config.GetSection(AdminOptions.Section).Get<AdminOptions>() ?? new();

builder.AddNpgsqlDbContext<ApplicationDbContext>("identitydb",
    configureDbContextOptions: options => options.UseOpenIddict());

// Registered before data protection so migrations run before its key ring is first read.
builder.Services.AddHostedService<Seeder>();

// Keys for Identity cookies, antiforgery and 2FA tokens live in Postgres so they survive
// restarts and are shared across replicas.
builder.Services.AddDataProtection()
    .SetApplicationName("AspireIdp")
    .PersistKeysToDbContext<ApplicationDbContext>();

builder.Services
    .AddDefaultIdentity<ApplicationUser>(options =>
    {
        options.SignIn.RequireConfirmedAccount = false; // flip on once an email sender is wired up
        options.User.RequireUniqueEmail = true;
        options.Password.RequiredLength = 12;
        options.Password.RequiredUniqueChars = 4;
        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        options.Lockout.AllowedForNewUsers = true;
        options.ClaimsIdentity.UserNameClaimType = Claims.Name;
        options.ClaimsIdentity.UserIdClaimType = Claims.Subject;
        options.ClaimsIdentity.RoleClaimType = Claims.Role;
        options.ClaimsIdentity.EmailClaimType = Claims.Email;
    })
    .AddRoles<IdentityRole>()
    .AddEntityFrameworkStores<ApplicationDbContext>();

// Re-check the security stamp often so password changes / admin "sign out everywhere" bite quickly.
builder.Services.Configure<SecurityStampValidatorOptions>(o => o.ValidationInterval = TimeSpan.FromMinutes(5));

builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = "__Host-idp";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.ExpireTimeSpan = TimeSpan.FromHours(8);
    options.SlidingExpiration = true;
});
builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "__Host-idp-af";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});

builder.Services.AddAuthorizationBuilder()
    .AddPolicy(AdminPolicy.Name, p =>
    {
        p.AddAuthenticationSchemes(IdentityConstants.ApplicationScheme);
        p.RequireAuthenticatedUser().RequireRole("admin");
        if (adminOptions.RequireTwoFactor)
            p.RequireClaim("amr", "mfa");
    });

// Periodically prune expired tokens/authorizations.
builder.Services.AddQuartz(options =>
{
    options.UseSimpleTypeLoader();
    options.UseInMemoryStore();
});
builder.Services.AddQuartzHostedService(options => options.WaitForJobsToComplete = true);

builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore().UseDbContext<ApplicationDbContext>();
        options.UseQuartz();
    })
    .AddServer(options =>
    {
        if (config["Identity:Issuer"] is { Length: > 0 } issuer)
            options.SetIssuer(new Uri(issuer));

        options.SetAuthorizationEndpointUris("connect/authorize")
               .SetTokenEndpointUris("connect/token")
               .SetUserInfoEndpointUris("connect/userinfo")
               .SetEndSessionEndpointUris("connect/endsession")
               .SetIntrospectionEndpointUris("connect/introspect")
               .SetRevocationEndpointUris("connect/revoke")
               .SetDeviceAuthorizationEndpointUris("connect/device")
               .SetEndUserVerificationEndpointUris("connect/verify");

        options.AllowAuthorizationCodeFlow()
               .AllowRefreshTokenFlow()
               .AllowClientCredentialsFlow()
               .AllowDeviceAuthorizationFlow();

        options.RequireProofKeyForCodeExchange();

        options.RegisterScopes(Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.Roles,
                               Scopes.OfflineAccess, Seeder.ApiScope);

        // Short-lived access tokens + rotating, single-use refresh tokens. Rolling refresh tokens are
        // on by default in OpenIddict: each refresh redeems the old token and issues a new one, and
        // replaying a redeemed token outside the leeway revokes the whole token chain.
        options.SetAccessTokenLifetime(tokenOptions.AccessTokenLifetime)
               .SetIdentityTokenLifetime(tokenOptions.IdentityTokenLifetime)
               .SetAuthorizationCodeLifetime(tokenOptions.AuthorizationCodeLifetime)
               .SetRefreshTokenLifetime(tokenOptions.RefreshTokenLifetime)
               .SetRefreshTokenReuseLeeway(tokenOptions.RefreshTokenReuseLeeway);

        ConfigureCredentials(options, certOptions, isDev);

        options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableEndSessionEndpointPassthrough()
               .EnableTokenEndpointPassthrough()
               .EnableUserInfoEndpointPassthrough()
               .EnableEndUserVerificationEndpointPassthrough()
               .EnableStatusCodePagesIntegration();
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
    });

builder.Services.AddIdpRateLimiting(rateLimitOptions);

if (config.GetValue<bool>("ReverseProxy:Enabled"))
{
    // Behind a TLS-terminating proxy/ingress: trust X-Forwarded-* so issuer URLs and
    // rate-limit partitions use the real scheme/host/client IP.
    builder.Services.Configure<ForwardedHeadersOptions>(o =>
    {
        o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        o.KnownIPNetworks.Clear();
        o.KnownProxies.Clear();
    });
}

builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages(o =>
{
    o.Conventions.AuthorizeAreaFolder("Admin", "/", AdminPolicy.Name);
    o.Conventions.AuthorizePage("/Apps");
});
builder.Services.AddScoped<ScopeDescriber>();

var app = builder.Build();

if (config.GetValue<bool>("ReverseProxy:Enabled"))
{
    app.UseForwardedHeaders();
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseSecurityHeaders();
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapDefaultEndpoints();
app.MapControllers();
app.MapDefaultControllerRoute();
app.MapRazorPages();

app.Run();
return 0;

static void ConfigureCredentials(OpenIddictServerBuilder options, CertificateOptions certs, bool isDev)
{
    if (certs.Signing.Count > 0 || certs.Encryption.Count > 0)
    {
        if (certs.Signing.Count == 0 || certs.Encryption.Count == 0)
            throw new InvalidOperationException("Configure both Certificates:Signing and Certificates:Encryption.");

        foreach (var source in certs.Signing)
            options.AddSigningCertificate(CertificateLoader.Load(source));
        foreach (var source in certs.Encryption)
            options.AddEncryptionCertificate(CertificateLoader.Load(source));
        return;
    }

    if (!isDev)
    {
        throw new InvalidOperationException(
            "No signing/encryption certificates configured. Set Certificates:Signing and Certificates:Encryption " +
            "(run `dotnet run --project src/AspireIdp.Identity -- generate-certs` to create a pair).");
    }

    // Development only: per-machine self-signed certs stored in the user's cert store.
    options.AddDevelopmentEncryptionCertificate()
           .AddDevelopmentSigningCertificate();
}

public static class AdminPolicy
{
    public const string Name = "Admin";
}
