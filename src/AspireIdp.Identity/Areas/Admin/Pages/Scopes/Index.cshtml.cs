using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;

namespace AspireIdp.Identity.Areas.Admin.Pages.Scopes;

public sealed class IndexModel(IOpenIddictScopeManager scopes) : PageModel
{
    public sealed record Row(string Id, string Name, string? DisplayName, IReadOnlyList<string> Resources);

    public List<Row> Rows { get; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        await foreach (var s in scopes.ListAsync(count: null, offset: null, ct))
        {
            Rows.Add(new Row((await scopes.GetIdAsync(s, ct))!, (await scopes.GetNameAsync(s, ct))!,
                await scopes.GetDisplayNameAsync(s, ct), await scopes.GetResourcesAsync(s, ct)));
        }
        Rows.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
    }
}
