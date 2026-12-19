using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;

namespace AspireIdp.Identity.Areas.Admin.Pages.Scopes;

public sealed class EditModel(IOpenIddictScopeManager scopes, ILogger<EditModel> logger) : PageModel
{
    public sealed class ScopeInput
    {
        [Required, RegularExpression(@"^[A-Za-z0-9._:/-]{2,100}$", ErrorMessage = "No spaces or quotes.")]
        public string Name { get; set; } = "";
        public string? DisplayName { get; set; }
        public string? Description { get; set; }
        public string? Resources { get; set; }
    }

    [BindProperty] public ScopeInput Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }
    public bool IsNew => string.IsNullOrEmpty(Id);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (IsNew) return Page();
        var scope = await scopes.FindByIdAsync(Id!, ct);
        if (scope is null) return NotFound();
        Input = new ScopeInput
        {
            Name = (await scopes.GetNameAsync(scope, ct))!,
            DisplayName = await scopes.GetDisplayNameAsync(scope, ct),
            Description = await scopes.GetDescriptionAsync(scope, ct),
            Resources = string.Join('\n', await scopes.GetResourcesAsync(scope, ct)),
        };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        object? scope = null;
        if (!IsNew && (scope = await scopes.FindByIdAsync(Id!, ct)) is null) return NotFound();
        if (IsNew && await scopes.FindByNameAsync(Input.Name, ct) is not null)
            ModelState.AddModelError("Input.Name", "That scope already exists.");
        if (!ModelState.IsValid) return Page();

        var d = new OpenIddictScopeDescriptor();
        if (scope is not null) await scopes.PopulateAsync(d, scope, ct);
        d.Name = Input.Name;
        d.DisplayName = Input.DisplayName;
        d.Description = Input.Description;
        d.Resources.Clear();
        d.Resources.UnionWith(AdminHelpers.Lines(Input.Resources));

        if (scope is null) scope = await scopes.CreateAsync(d, ct);
        else await scopes.UpdateAsync(scope, d, ct);

        logger.LogInformation("Admin {Admin} saved scope {Scope}", User.Identity?.Name, d.Name);
        TempData["Message"] = $"Saved scope {d.Name}. Clients must be granted it before they can request it.";
        return RedirectToPage(new { id = await scopes.GetIdAsync(scope, ct) });
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        var scope = Id is null ? null : await scopes.FindByIdAsync(Id, ct);
        if (scope is null) return NotFound();
        var name = await scopes.GetNameAsync(scope, ct);
        await scopes.DeleteAsync(scope, ct);
        logger.LogInformation("Admin {Admin} deleted scope {Scope}", User.Identity?.Name, name);
        TempData["Message"] = $"Deleted scope {name}.";
        return RedirectToPage("Index");
    }
}
