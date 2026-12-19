using AspireIdp.Identity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspireIdp.Identity.Pages;

/// <summary>Lets a signed-in user see and revoke the apps they've granted access to.</summary>
public sealed class AppsModel(
    UserManager<ApplicationUser> users,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictApplicationManager applications,
    IOpenIddictTokenManager tokens,
    ILogger<AppsModel> logger) : PageModel
{
    public sealed record Grant(string Id, string Application, string Type, IReadOnlyList<string> Scopes, DateTimeOffset? Created);

    public List<Grant> Grants { get; } = [];

    [TempData] public string? Message { get; set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        var subject = users.GetUserId(User)!;
        await foreach (var auth in authorizations.FindBySubjectAsync(subject, ct))
        {
            if (!await authorizations.HasStatusAsync(auth, Statuses.Valid, ct)) continue;

            var appId = await authorizations.GetApplicationIdAsync(auth, ct);
            var app = appId is null ? null : await applications.FindByIdAsync(appId, ct);
            Grants.Add(new Grant(
                (await authorizations.GetIdAsync(auth, ct))!,
                app is null ? "(deleted app)" : await applications.GetLocalizedDisplayNameAsync(app, ct) ?? await applications.GetClientIdAsync(app, ct) ?? "?",
                await authorizations.GetTypeAsync(auth, ct) ?? "",
                await authorizations.GetScopesAsync(auth, ct),
                await authorizations.GetCreationDateAsync(auth, ct)));
        }
        Grants.Sort((a, b) => Nullable.Compare(b.Created, a.Created));
    }

    public async Task<IActionResult> OnPostRevokeAsync(string id, CancellationToken ct)
    {
        var auth = await authorizations.FindByIdAsync(id, ct);
        // Only ever touch the caller's own authorizations.
        if (auth is null || await authorizations.GetSubjectAsync(auth, ct) != users.GetUserId(User))
            return NotFound();

        await authorizations.TryRevokeAsync(auth, ct);
        await tokens.RevokeByAuthorizationIdAsync(id, ct);
        logger.LogInformation("User {Subject} revoked authorization {AuthorizationId}", users.GetUserId(User), id);
        Message = "Access revoked. The app will need to ask again.";
        return RedirectToPage();
    }
}
