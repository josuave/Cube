using System.ComponentModel.DataAnnotations;
using System.Net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using OidcScopes = OpenIddict.Abstractions.OpenIddictConstants.Scopes;

namespace AspireIdp.Identity.Areas.Admin.Pages.Clients;

public sealed class EditModel(
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes,
    ILogger<EditModel> logger) : PageModel
{
    public static readonly string[] GrantTypeOptions =
        [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials, GrantTypes.DeviceCode];

    public static readonly (string Value, string Label)[] EndpointOptions =
    [
        (Permissions.Endpoints.EndSession, "End session (logout)"),
        (Permissions.Endpoints.Revocation, "Token revocation"),
        (Permissions.Endpoints.Introspection, "Token introspection (resource servers)"),
    ];

    public static readonly string[] ConsentTypeOptions =
        [ConsentTypes.Explicit, ConsentTypes.Implicit, ConsentTypes.External, ConsentTypes.Systematic];

    public sealed class ClientInput
    {
        [Required, RegularExpression(@"^[A-Za-z0-9._:-]{2,100}$", ErrorMessage = "Letters, digits and . _ : - only.")]
        public string ClientId { get; set; } = "";
        public string? DisplayName { get; set; }
        [Required] public string ClientType { get; set; } = ClientTypes.Confidential;
        [Required] public string ConsentType { get; set; } = ConsentTypes.Explicit;
        public string? RedirectUris { get; set; }
        public string? PostLogoutRedirectUris { get; set; }
        public List<string> GrantTypes { get; set; } = [];
        public List<string> Endpoints { get; set; } = [];
        public List<string> Scopes { get; set; } = [];
        public bool RequirePkce { get; set; } = true;
    }

    [BindProperty(SupportsGet = false)] public ClientInput Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }
    public bool IsNew => string.IsNullOrEmpty(Id);
    public List<string> ScopeOptions { get; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        await LoadScopeOptionsAsync(ct);
        if (IsNew)
        {
            Input.GrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];
            Input.Endpoints = [Permissions.Endpoints.EndSession, Permissions.Endpoints.Revocation];
            Input.Scopes = [OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email];
            return Page();
        }

        var app = await applications.FindByIdAsync(Id!, ct);
        if (app is null) return NotFound();

        var d = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(d, app, ct);
        Input = new ClientInput
        {
            ClientId = d.ClientId!,
            DisplayName = d.DisplayName,
            ClientType = d.ClientType ?? ClientTypes.Confidential,
            ConsentType = d.ConsentType ?? ConsentTypes.Explicit,
            RedirectUris = string.Join('\n', d.RedirectUris),
            PostLogoutRedirectUris = string.Join('\n', d.PostLogoutRedirectUris),
            GrantTypes = [.. d.Permissions.Where(p => p.StartsWith(Permissions.Prefixes.GrantType)).Select(p => p[Permissions.Prefixes.GrantType.Length..])],
            Endpoints = [.. d.Permissions.Where(p => EndpointOptions.Any(e => e.Value == p))],
            Scopes = [.. d.Permissions.Where(p => p.StartsWith(Permissions.Prefixes.Scope)).Select(p => p[Permissions.Prefixes.Scope.Length..])],
            RequirePkce = d.Requirements.Contains(Requirements.Features.ProofKeyForCodeExchange),
        };
        // openid isn't a permission in OpenIddict; show it ticked when the client can sign users in.
        if (Input.GrantTypes.Contains(GrantTypes.AuthorizationCode) || Input.GrantTypes.Contains(GrantTypes.DeviceCode))
            Input.Scopes.Insert(0, OidcScopes.OpenId);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        await LoadScopeOptionsAsync(ct);
        object? app = null;
        if (!IsNew && (app = await applications.FindByIdAsync(Id!, ct)) is null) return NotFound();

        var redirectUris = ParseUris(Input.RedirectUris, nameof(Input.RedirectUris));
        var logoutUris = ParseUris(Input.PostLogoutRedirectUris, nameof(Input.PostLogoutRedirectUris));
        var isPublic = Input.ClientType == ClientTypes.Public;

        if (Input.GrantTypes.Count == 0)
            ModelState.AddModelError("", "Pick at least one grant type.");
        if (Input.GrantTypes.Contains(GrantTypes.AuthorizationCode) && redirectUris.Count == 0)
            ModelState.AddModelError(nameof(Input.RedirectUris), "Authorization code clients need at least one redirect URI.");
        if (isPublic && Input.GrantTypes.Contains(GrantTypes.ClientCredentials))
            ModelState.AddModelError("", "Public clients can't use client_credentials.");
        if (isPublic && Input.Endpoints.Contains(Permissions.Endpoints.Introspection))
            ModelState.AddModelError("", "Public clients can't use introspection.");
        if (isPublic && Input.GrantTypes.Contains(GrantTypes.AuthorizationCode) && !Input.RequirePkce)
            ModelState.AddModelError(nameof(Input.RequirePkce), "Public clients must use PKCE.");
        if (IsNew && await applications.FindByClientIdAsync(Input.ClientId, ct) is not null)
            ModelState.AddModelError(nameof(Input.ClientId), "That client ID is taken.");

        if (!ModelState.IsValid) return Page();

        var d = new OpenIddictApplicationDescriptor();
        if (app is not null) await applications.PopulateAsync(d, app, ct);

        d.ClientId = Input.ClientId;
        d.DisplayName = string.IsNullOrWhiteSpace(Input.DisplayName) ? null : Input.DisplayName.Trim();
        d.ConsentType = Input.ConsentType;
        d.RedirectUris.Clear(); d.RedirectUris.UnionWith(redirectUris);
        d.PostLogoutRedirectUris.Clear(); d.PostLogoutRedirectUris.UnionWith(logoutUris);
        d.Permissions.Clear(); d.Permissions.UnionWith(BuildPermissions());
        d.Requirements.Remove(Requirements.Features.ProofKeyForCodeExchange);
        if (Input.RequirePkce) d.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

        string? newSecret = null;
        var wasConfidential = d.ClientType == ClientTypes.Confidential;
        d.ClientType = Input.ClientType;
        if (isPublic)
        {
            d.ClientSecret = null;
        }
        else if (IsNew || !wasConfidential)
        {
            d.ClientSecret = newSecret = AdminHelpers.NewSecret();
        }

        if (app is null)
        {
            app = await applications.CreateAsync(d, ct);
            logger.LogInformation("Admin {Admin} created client {ClientId}", User.Identity?.Name, d.ClientId);
        }
        else
        {
            await applications.UpdateAsync(app, d, ct);
            logger.LogInformation("Admin {Admin} updated client {ClientId}", User.Identity?.Name, d.ClientId);
        }

        TempData["Message"] = $"Saved client {d.ClientId}.";
        if (newSecret is not null) TempData["NewSecret"] = newSecret;
        return RedirectToPage(new { id = await applications.GetIdAsync(app, ct) });
    }

    public async Task<IActionResult> OnPostRotateSecretAsync(CancellationToken ct)
    {
        var app = Id is null ? null : await applications.FindByIdAsync(Id, ct);
        if (app is null) return NotFound();
        if (!await applications.HasClientTypeAsync(app, ClientTypes.Confidential)) return BadRequest();

        var secret = AdminHelpers.NewSecret();
        await applications.UpdateAsync(app, secret, ct);
        logger.LogInformation("Admin {Admin} rotated secret for client {ClientId}", User.Identity?.Name, await applications.GetClientIdAsync(app, ct));
        TempData["Message"] = "Secret rotated. The old secret no longer works.";
        TempData["NewSecret"] = secret;
        return RedirectToPage(new { id = Id });
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        var app = Id is null ? null : await applications.FindByIdAsync(Id, ct);
        if (app is null) return NotFound();
        var clientId = await applications.GetClientIdAsync(app, ct);
        await applications.DeleteAsync(app, ct); // also removes its authorizations and tokens
        logger.LogInformation("Admin {Admin} deleted client {ClientId}", User.Identity?.Name, clientId);
        TempData["Message"] = $"Deleted client {clientId}.";
        return RedirectToPage("Index");
    }

    private IEnumerable<string> BuildPermissions()
    {
        var p = new HashSet<string>(StringComparer.Ordinal);
        foreach (var gt in Input.GrantTypes.Intersect(GrantTypeOptions))
        {
            p.Add(Permissions.Prefixes.GrantType + gt);
            p.Add(Permissions.Endpoints.Token);
            if (gt == GrantTypes.AuthorizationCode)
            {
                p.Add(Permissions.Endpoints.Authorization);
                p.Add(Permissions.ResponseTypes.Code);
            }
            if (gt == GrantTypes.DeviceCode)
                p.Add(Permissions.Endpoints.DeviceAuthorization);
        }
        foreach (var e in Input.Endpoints.Where(e => EndpointOptions.Any(o => o.Value == e)))
            p.Add(e);
        // openid needs no permission; everything else is "scp:<name>".
        foreach (var s in Input.Scopes.Where(s => s != OidcScopes.OpenId && ScopeOptions.Contains(s)))
            p.Add(Permissions.Prefixes.Scope + s);
        return p;
    }

    private List<Uri> ParseUris(string? text, string field)
    {
        var list = new List<Uri>();
        foreach (var line in AdminHelpers.Lines(text))
        {
            if (!Uri.TryCreate(line, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.Fragment))
            {
                ModelState.AddModelError("Input." + field, $"'{line}' is not an absolute URI without a fragment.");
                continue;
            }
            // Plain http only for loopback (RFC 8252). Custom schemes (native apps) are allowed.
            if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback && !IPAddress.TryParse(uri.Host, out _) && uri.Host != "localhost")
            {
                ModelState.AddModelError("Input." + field, $"'{line}' must use https (http is only allowed for localhost).");
                continue;
            }
            list.Add(uri);
        }
        return list;
    }

    private async Task LoadScopeOptionsAsync(CancellationToken ct)
    {
        ScopeOptions.AddRange([OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email, OidcScopes.Phone, OidcScopes.Roles, OidcScopes.OfflineAccess]);
        await foreach (var s in scopes.ListAsync(count: null, offset: null, ct))
        {
            var name = await scopes.GetNameAsync(s, ct);
            if (name is not null && !ScopeOptions.Contains(name)) ScopeOptions.Add(name);
        }
    }
}
