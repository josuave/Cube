using System.Collections.Immutable;
using System.Security.Claims;
using AspireIdp.Identity.Data;
using AspireIdp.Identity.Security;
using AspireIdp.Identity.ViewModels;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspireIdp.Identity.Controllers;

public sealed class AuthorizationController(
    IOpenIddictApplicationManager applicationManager,
    IOpenIddictAuthorizationManager authorizationManager,
    IOpenIddictScopeManager scopeManager,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager,
    ScopeDescriber scopeDescriber,
    IOptions<IdentityOptions> identityOptions) : Controller
{
    // ---------------------------------------------------------------- authorize

    [HttpGet("~/connect/authorize"), HttpPost("~/connect/authorize"), IgnoreAntiforgeryToken]
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        var result = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

        // Not signed in, or prompt=login, or max_age exceeded: bounce through the Identity login page.
        if (!result.Succeeded || request.HasPromptValue(PromptValues.Login) ||
            (request.MaxAge is not null && result.Properties?.IssuedUtc is not null &&
             TimeProvider.System.GetUtcNow() - result.Properties.IssuedUtc > TimeSpan.FromSeconds(request.MaxAge.Value)))
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return ForbidWith(Error(Errors.LoginRequired, "The user is not logged in."));
            }

            // Strip prompt=login so we don't loop after the user signs in.
            var parameters = Request.HasFormContentType
                ? Request.Form.Where(p => p.Key != Parameters.Prompt).ToList()
                : Request.Query.Where(p => p.Key != Parameters.Prompt).ToList();
            var prompt = string.Join(" ", request.GetPromptValues().Remove(PromptValues.Login));
            if (!string.IsNullOrEmpty(prompt)) parameters.Add(KeyValuePair.Create(Parameters.Prompt, new StringValues(prompt)));

            return Challenge(new AuthenticationProperties
            {
                RedirectUri = Request.PathBase + Request.Path + QueryString.Create(parameters)
            }, IdentityConstants.ApplicationScheme);
        }

        var user = await userManager.GetUserAsync(result.Principal)
            ?? throw new InvalidOperationException("The user details cannot be retrieved.");
        var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The client application cannot be found.");

        var authorizations = await authorizationManager.FindAsync(
            subject: await userManager.GetUserIdAsync(user),
            client: await applicationManager.GetIdAsync(application),
            status: Statuses.Valid,
            type: AuthorizationTypes.Permanent,
            scopes: request.GetScopes()).ToListAsync();

        switch (await applicationManager.GetConsentTypeAsync(application))
        {
            case ConsentTypes.External when authorizations.Count is 0:
                return ForbidWith(Error(Errors.ConsentRequired, "The logged in user is not allowed to access this client application."));

            case ConsentTypes.Implicit:
            case ConsentTypes.External when authorizations.Count is not 0:
            case ConsentTypes.Explicit when authorizations.Count is not 0 && !request.HasPromptValue(PromptValues.Consent):
                return await IssueAsync(user, application, request.GetScopes(), authorizations.LastOrDefault());

            case ConsentTypes.Explicit when request.HasPromptValue(PromptValues.None):
            case ConsentTypes.Systematic when request.HasPromptValue(PromptValues.None):
                return ForbidWith(Error(Errors.ConsentRequired, "Interactive user consent is required."));

            default:
                return View("Consent", new ConsentViewModel
                {
                    ApplicationName = await applicationManager.GetLocalizedDisplayNameAsync(application) ?? request.ClientId!,
                    UserName = await userManager.GetUserNameAsync(user),
                    Scopes = await scopeDescriber.DescribeAsync(request.GetScopes()),
                    OfflineAccess = request.HasScope(Scopes.OfflineAccess),
                    Parameters = (Request.HasFormContentType ? Request.Form.AsEnumerable() : Request.Query.AsEnumerable())
                        .SelectMany(p => p.Value.Select(v => KeyValuePair.Create(p.Key, v)))
                });
        }
    }

    [Authorize(AuthenticationSchemes = "Identity.Application"), FormValueRequired("submit.Accept")]
    [HttpPost("~/connect/authorize"), ValidateAntiForgeryToken]
    public async Task<IActionResult> Accept()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        var user = await userManager.GetUserAsync(User)
            ?? throw new InvalidOperationException("The user details cannot be retrieved.");
        var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The client application cannot be found.");

        // Granular consent: the user may untick optional scopes. Never grant more than was requested.
        var posted = Request.Form["granted_scope"].Where(v => !string.IsNullOrEmpty(v)).Select(v => v!).ToHashSet(StringComparer.Ordinal);
        var granted = request.GetScopes()
            .Where(s => ScopeDescriber.IsRequired(s) || posted.Contains(s))
            .ToImmutableArray();
        var remember = Request.Form["remember"] == "true";

        var authorizations = await authorizationManager.FindAsync(
            subject: await userManager.GetUserIdAsync(user),
            client: await applicationManager.GetIdAsync(application),
            status: Statuses.Valid,
            type: AuthorizationTypes.Permanent,
            scopes: granted).ToListAsync();

        if (authorizations.Count is 0 && await applicationManager.HasConsentTypeAsync(application, ConsentTypes.External))
        {
            return ForbidWith(Error(Errors.ConsentRequired, "The logged in user is not allowed to access this client application."));
        }

        return await IssueAsync(user, application, granted, authorizations.LastOrDefault(),
            remember ? AuthorizationTypes.Permanent : AuthorizationTypes.AdHoc);
    }

    [Authorize(AuthenticationSchemes = "Identity.Application"), FormValueRequired("submit.Deny")]
    [HttpPost("~/connect/authorize"), ValidateAntiForgeryToken]
    public IActionResult Deny() => Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    // ---------------------------------------------------------------- device flow verification

    [Authorize(AuthenticationSchemes = "Identity.Application"), HttpGet("~/connect/verify"), IgnoreAntiforgeryToken]
    public async Task<IActionResult> Verify()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (string.IsNullOrEmpty(request.UserCode))
        {
            return View(new VerifyViewModel());
        }

        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Succeeded && !string.IsNullOrEmpty(result.Principal.GetClaim(Claims.ClientId)))
        {
            var application = await applicationManager.FindByClientIdAsync(result.Principal.GetClaim(Claims.ClientId)!)
                ?? throw new InvalidOperationException("The client application cannot be found.");

            return View(new VerifyViewModel
            {
                ApplicationName = await applicationManager.GetLocalizedDisplayNameAsync(application),
                Scopes = await scopeDescriber.DescribeAsync(result.Principal.GetScopes()),
                UserCode = request.UserCode
            });
        }

        return View(new VerifyViewModel
        {
            Error = Errors.InvalidToken,
            ErrorDescription = "The specified user code is not valid. Please make sure you typed it correctly."
        });
    }

    [Authorize(AuthenticationSchemes = "Identity.Application"), FormValueRequired("submit.Accept")]
    [HttpPost("~/connect/verify"), ValidateAntiForgeryToken]
    public async Task<IActionResult> VerifyAccept()
    {
        var user = await userManager.GetUserAsync(User)
            ?? throw new InvalidOperationException("The user details cannot be retrieved.");

        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Succeeded && !string.IsNullOrEmpty(result.Principal.GetClaim(Claims.ClientId)))
        {
            var identity = await CreateIdentityAsync(user, result.Principal.GetScopes());
            return SignIn(new ClaimsPrincipal(identity),
                new AuthenticationProperties { RedirectUri = "/" },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return View("Verify", new VerifyViewModel
        {
            Error = Errors.InvalidToken,
            ErrorDescription = "The specified user code is not valid. Please make sure you typed it correctly."
        });
    }

    [Authorize(AuthenticationSchemes = "Identity.Application"), FormValueRequired("submit.Deny")]
    [HttpPost("~/connect/verify"), ValidateAntiForgeryToken]
    public IActionResult VerifyDeny() => Forbid(
        new AuthenticationProperties { RedirectUri = "/" },
        OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    // ---------------------------------------------------------------- end session

    [HttpGet("~/connect/endsession")]
    public IActionResult EndSession() => View();

    [ActionName(nameof(EndSession)), HttpPost("~/connect/endsession"), ValidateAntiForgeryToken]
    public async Task<IActionResult> EndSessionPost()
    {
        await signInManager.SignOutAsync();
        return SignOut(new AuthenticationProperties { RedirectUri = "/" },
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // ---------------------------------------------------------------- token

    [HttpPost("~/connect/token"), IgnoreAntiforgeryToken, Produces("application/json")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (request.IsClientCredentialsGrantType())
        {
            var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
                ?? throw new InvalidOperationException("The client application cannot be found.");

            var identity = new ClaimsIdentity(
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Subject, await applicationManager.GetClientIdAsync(application));
            identity.SetClaim(Claims.Name, await applicationManager.GetDisplayNameAsync(application));
            identity.SetScopes(request.GetScopes());
            identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());
            identity.SetDestinations(GetDestinations);

            return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType() || request.IsDeviceCodeGrantType())
        {
            var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            var user = await userManager.FindByIdAsync(result.Principal!.GetClaim(Claims.Subject)!);
            if (user is null)
            {
                return ForbidWith(Error(Errors.InvalidGrant, "The token is no longer valid."));
            }
            if (!await signInManager.CanSignInAsync(user) || await userManager.IsLockedOutAsync(user))
            {
                return ForbidWith(Error(Errors.InvalidGrant, "The user is no longer allowed to sign in."));
            }

            // Password change, 2FA reset or admin "sign out everywhere" rotates the security stamp,
            // which invalidates every outstanding code / refresh token / device code for the user.
            if (userManager.SupportsUserSecurityStamp &&
                result.Principal!.GetClaim(SecurityStampClaimType) != await userManager.GetSecurityStampAsync(user))
            {
                return ForbidWith(Error(Errors.InvalidGrant, "The user's credentials have changed. Please sign in again."));
            }

            // Refresh claims from the store so role/profile changes propagate on refresh.
            var identity = new ClaimsIdentity(result.Principal!.Claims,
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            await PopulateUserClaimsAsync(identity, user);
            identity.SetDestinations(GetDestinations);

            return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        throw new InvalidOperationException("The specified grant type is not supported.");
    }

    // ---------------------------------------------------------------- userinfo

    [Authorize(AuthenticationSchemes = OpenIddict.Validation.AspNetCore.OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("~/connect/userinfo"), HttpPost("~/connect/userinfo"), IgnoreAntiforgeryToken, Produces("application/json")]
    public async Task<IActionResult> UserInfo()
    {
        var user = await userManager.FindByIdAsync(User.GetClaim(Claims.Subject)!);
        if (user is null)
        {
            return Challenge(Error(Errors.InvalidToken, "The specified access token is bound to an account that no longer exists."),
                OpenIddict.Validation.AspNetCore.OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [Claims.Subject] = await userManager.GetUserIdAsync(user)
        };

        if (User.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = user.UserName!;
            if (user.GivenName is not null) claims[Claims.GivenName] = user.GivenName;
            if (user.FamilyName is not null) claims[Claims.FamilyName] = user.FamilyName;
        }
        if (User.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = user.Email!;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }
        if (User.HasScope(Scopes.Phone) && user.PhoneNumber is not null)
        {
            claims[Claims.PhoneNumber] = user.PhoneNumber;
            claims[Claims.PhoneNumberVerified] = user.PhoneNumberConfirmed;
        }
        if (User.HasScope(Scopes.Roles))
        {
            claims[Claims.Role] = await userManager.GetRolesAsync(user);
        }

        return Ok(claims);
    }

    // ---------------------------------------------------------------- helpers

    private string SecurityStampClaimType => identityOptions.Value.ClaimsIdentity.SecurityStampClaimType;

    private async Task<IActionResult> IssueAsync(ApplicationUser user, object application,
        ImmutableArray<string> scopes, object? authorization, string type = AuthorizationTypes.Permanent)
    {
        var identity = await CreateIdentityAsync(user, scopes);

        // Permanent: remembered, so the user isn't asked again. Ad-hoc: just this sign-in
        // (still tracked so its refresh tokens can be revoked).
        authorization ??= await authorizationManager.CreateAsync(
            identity: identity,
            subject: await userManager.GetUserIdAsync(user),
            client: (await applicationManager.GetIdAsync(application))!,
            type: type,
            scopes: identity.GetScopes());

        identity.SetAuthorizationId(await authorizationManager.GetIdAsync(authorization));
        identity.SetDestinations(GetDestinations);

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<ClaimsIdentity> CreateIdentityAsync(ApplicationUser user, ImmutableArray<string> scopes)
    {
        var identity = new ClaimsIdentity(
            authenticationType: TokenValidationParameters.DefaultAuthenticationType,
            nameType: Claims.Name,
            roleType: Claims.Role);

        await PopulateUserClaimsAsync(identity, user);
        identity.SetScopes(scopes);
        identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());
        identity.SetDestinations(GetDestinations);
        return identity;
    }

    private async Task PopulateUserClaimsAsync(ClaimsIdentity identity, ApplicationUser user)
    {
        identity.SetClaim(Claims.Subject, await userManager.GetUserIdAsync(user))
                .SetClaim(Claims.Email, await userManager.GetEmailAsync(user))
                .SetClaim(Claims.Name, await userManager.GetUserNameAsync(user))
                .SetClaim(Claims.PreferredUsername, await userManager.GetUserNameAsync(user))
                .SetClaim(Claims.GivenName, user.GivenName)
                .SetClaim(Claims.FamilyName, user.FamilyName)
                .SetClaims(Claims.Role, [.. await userManager.GetRolesAsync(user)]);

        // Kept only in server-side tokens (codes, refresh tokens); never given a destination.
        if (userManager.SupportsUserSecurityStamp)
            identity.SetClaim(SecurityStampClaimType, await userManager.GetSecurityStampAsync(user));
    }

    private IEnumerable<string> GetDestinations(Claim claim)
    {
        switch (claim.Type)
        {
            case Claims.Name or Claims.PreferredUsername or Claims.GivenName or Claims.FamilyName:
                yield return Destinations.AccessToken;
                if (claim.Subject!.HasScope(Scopes.Profile)) yield return Destinations.IdentityToken;
                yield break;

            case Claims.Email:
                yield return Destinations.AccessToken;
                if (claim.Subject!.HasScope(Scopes.Email)) yield return Destinations.IdentityToken;
                yield break;

            case Claims.Role:
                yield return Destinations.AccessToken;
                if (claim.Subject!.HasScope(Scopes.Roles)) yield return Destinations.IdentityToken;
                yield break;

            // Never leak the security stamp.
            case var t when t == SecurityStampClaimType: yield break;

            default:
                yield return Destinations.AccessToken;
                yield break;
        }
    }

    private static AuthenticationProperties Error(string error, string description) => new(new Dictionary<string, string?>
    {
        [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
    });

    private IActionResult ForbidWith(AuthenticationProperties properties) =>
        Forbid(properties, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
}
