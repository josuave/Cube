using System.Security.Claims;
using OpenIddict.Validation.AspNetCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

var authority = builder.Configuration["Identity:Authority"]
    ?? throw new InvalidOperationException("Identity:Authority is not configured.");

builder.Services.AddOpenIddict()
    .AddValidation(options =>
    {
        // Pulls signing keys from the IdP's discovery document; validates JWTs locally.
        options.SetIssuer(authority);
        options.AddAudiences("resource_server");

        // Token encryption is on by default in OpenIddict. Either share the encryption key with
        // the API, or (as here) use introspection so the IdP decrypts and validates the token.
        options.UseIntrospection()
               .SetClientId("resource_server")
               .SetClientSecret(builder.Configuration["Identity:ClientSecret"] ?? "resource-server-dev-secret");

        options.UseSystemNetHttp();
        options.UseAspNetCore();
    });

builder.Services.AddAuthentication(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("api", p => p.RequireAuthenticatedUser().RequireAssertion(ctx => ctx.User.HasScope("api")))
    .AddPolicy("admin", p => p.RequireAuthenticatedUser().RequireRole("admin"));

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapDefaultEndpoints();

app.MapGet("/", () => "AspireIdp sample API");

app.MapGet("/me", (ClaimsPrincipal user) => new
{
    subject = user.FindFirstValue(Claims.Subject),
    name = user.FindFirstValue(Claims.Name),
    client = user.FindFirstValue(Claims.ClientId),
    scopes = user.GetScopes(),
    roles = user.FindAll(Claims.Role).Select(c => c.Value)
}).RequireAuthorization("api");

app.MapGet("/admin", (ClaimsPrincipal user) => $"Hello admin {user.Identity?.Name}")
   .RequireAuthorization("admin");

app.Run();
