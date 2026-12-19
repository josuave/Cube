using AspireIdp.Identity.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace AspireIdp.Identity.Areas.Admin.Pages;

public sealed class IndexModel(
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    UserManager<ApplicationUser> users) : PageModel
{
    public long Clients { get; private set; }
    public long Scopes { get; private set; }
    public long Users { get; private set; }
    public long Authorizations { get; private set; }
    public long Tokens { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Clients = await applications.CountAsync(ct);
        Scopes = await scopes.CountAsync(ct);
        Users = await users.Users.LongCountAsync(ct);
        Authorizations = await authorizations.CountAsync(ct);
        Tokens = await tokens.CountAsync(ct);
    }
}
