using System.Net.Http.Headers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using AspireIdp.WebClient;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.Cookie.Name = "__Host-web";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Events.OnValidatePrincipal = TokenRefresher.ValidatePrincipalAsync;
    })
    .AddOpenIdConnect(options =>
    {
        options.Authority = builder.Configuration["Identity:Authority"];
        options.ClientId = "web";
        options.ClientSecret = builder.Configuration["Identity:ClientSecret"];
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.UsePkce = true;
        options.SaveTokens = true;
        options.GetClaimsFromUserInfoEndpoint = true;
        options.MapInboundClaims = false;
        options.TokenValidationParameters.NameClaimType = "name";
        options.TokenValidationParameters.RoleClaimType = "role";
        options.Scope.Clear();
        foreach (var s in new[] { "openid", "profile", "email", "roles", "offline_access", "api" })
            options.Scope.Add(s);
    });

builder.Services.AddAuthorization();
builder.Services.AddRazorPages(o => o.Conventions.AuthorizePage("/Secure"));

// "api" resolves via Aspire service discovery.
builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri("https+http://api"));

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapDefaultEndpoints();
app.MapRazorPages();

app.MapGet("/login", () => Results.Challenge(new AuthenticationProperties { RedirectUri = "/Secure" }));
app.MapPost("/logout", async (HttpContext ctx) =>
{
    await TokenRefresher.RevokeAsync(ctx);
    return Results.SignOut(new AuthenticationProperties { RedirectUri = "/" },
        [CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme]);
});

app.MapGet("/call-api", async (HttpContext ctx, IHttpClientFactory factory) =>
{
    var token = await ctx.GetTokenAsync("access_token");
    var client = factory.CreateClient("api");
    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    var response = await client.GetAsync("/me");
    return Results.Content(await response.Content.ReadAsStringAsync(), "application/json", statusCode: (int)response.StatusCode);
}).RequireAuthorization();

app.Run();
