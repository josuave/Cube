using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspireIdp.Identity.Areas.Admin.Pages.Clients;

public sealed class IndexModel(IOpenIddictApplicationManager applications) : PageModel
{
    public sealed record Row(string Id, string ClientId, string? DisplayName, string? Type, string? Consent, IReadOnlyList<string> Grants);

    public List<Row> Rows { get; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        await foreach (var app in applications.ListAsync(count: null, offset: null, ct))
        {
            var permissions = await applications.GetPermissionsAsync(app, ct);
            Rows.Add(new Row(
                (await applications.GetIdAsync(app, ct))!,
                (await applications.GetClientIdAsync(app, ct))!,
                await applications.GetDisplayNameAsync(app, ct),
                await applications.GetClientTypeAsync(app, ct),
                await applications.GetConsentTypeAsync(app, ct),
                [.. permissions.Where(p => p.StartsWith(Permissions.Prefixes.GrantType)).Select(p => p[Permissions.Prefixes.GrantType.Length..])]));
        }
        Rows.Sort((a, b) => string.CompareOrdinal(a.ClientId, b.ClientId));
    }
}
