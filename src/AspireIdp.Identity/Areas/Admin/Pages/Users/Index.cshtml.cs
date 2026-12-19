using AspireIdp.Identity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace AspireIdp.Identity.Areas.Admin.Pages.Users;

public sealed class IndexModel(
    UserManager<ApplicationUser> users,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    ILogger<IndexModel> logger) : PageModel
{
    private const int PageSize = 50;

    public sealed record Row(string Id, string? Email, string? Name, IList<string> Roles, bool TwoFactor, bool LockedOut, bool IsSelf);

    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    public List<Row> Rows { get; } = [];
    public int Total { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        var query = users.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(Q))
        {
            var q = Q.Trim().ToUpperInvariant();
            query = query.Where(u => u.NormalizedEmail!.Contains(q) || u.NormalizedUserName!.Contains(q));
        }
        Total = await query.CountAsync(ct);
        var self = users.GetUserId(User);
        foreach (var u in await query.OrderBy(u => u.Email).Take(PageSize).ToListAsync(ct))
        {
            Rows.Add(new Row(u.Id, u.Email, $"{u.GivenName} {u.FamilyName}".Trim(), await users.GetRolesAsync(u),
                u.TwoFactorEnabled, u.LockoutEnd > DateTimeOffset.UtcNow, u.Id == self));
        }
    }

    public Task<IActionResult> OnPostLockAsync(string id) => Act(id, "locked", async u =>
    {
        await users.SetLockoutEnabledAsync(u, true);
        await users.SetLockoutEndDateAsync(u, DateTimeOffset.MaxValue);
        await SignOutEverywhere(u);
    });

    public Task<IActionResult> OnPostUnlockAsync(string id) => Act(id, "unlocked", async u =>
    {
        await users.SetLockoutEndDateAsync(u, null);
        await users.ResetAccessFailedCountAsync(u);
    }, allowSelf: true);

    public Task<IActionResult> OnPostToggleAdminAsync(string id) => Act(id, "admin role toggled", async u =>
    {
        if (await users.IsInRoleAsync(u, "admin")) await users.RemoveFromRoleAsync(u, "admin");
        else await users.AddToRoleAsync(u, "admin");
        // Role changes reach tokens on next refresh; rotate the stamp so the cookie re-validates too.
        await users.UpdateSecurityStampAsync(u);
    });

    public Task<IActionResult> OnPostSignOutAsync(string id) => Act(id, "signed out everywhere", SignOutEverywhere, allowSelf: true);

    /// <summary>Kills cookies (security stamp) and every authorization / refresh token the user holds.</summary>
    private async Task SignOutEverywhere(ApplicationUser u)
    {
        await users.UpdateSecurityStampAsync(u);
        await authorizations.RevokeBySubjectAsync(u.Id);
        await tokens.RevokeBySubjectAsync(u.Id);
    }

    private async Task<IActionResult> Act(string id, string what, Func<ApplicationUser, Task> action, bool allowSelf = false)
    {
        var user = await users.FindByIdAsync(id);
        if (user is null) return NotFound();
        if (!allowSelf && user.Id == users.GetUserId(User))
        {
            TempData["Message"] = "You can't do that to your own account.";
            return RedirectToPage(new { Q });
        }
        await action(user);
        logger.LogInformation("Admin {Admin}: user {User} {Action}", User.Identity?.Name, user.Email, what);
        TempData["Message"] = $"{user.Email}: {what}.";
        return RedirectToPage(new { Q });
    }
}
