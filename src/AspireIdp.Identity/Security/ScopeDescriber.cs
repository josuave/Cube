using AspireIdp.Identity.ViewModels;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspireIdp.Identity.Security;

/// <summary>Turns raw scope names into something a human can make a consent decision about.</summary>
public sealed class ScopeDescriber(IOpenIddictScopeManager scopes)
{
    private static readonly Dictionary<string, (string Name, string Description)> BuiltIn = new()
    {
        [Scopes.OpenId] = ("Sign you in", "Confirm your identity to the application."),
        [Scopes.Profile] = ("Your profile", "Your name and username."),
        [Scopes.Email] = ("Your email address", "Your email address and whether it is verified."),
        [Scopes.Phone] = ("Your phone number", "Your phone number and whether it is verified."),
        [Scopes.Roles] = ("Your roles", "The roles you have been assigned."),
        [Scopes.OfflineAccess] = ("Stay signed in", "Keep access while you are away, until you revoke it."),
    };

    /// <summary>Scopes that cannot be unticked on the consent screen.</summary>
    public static bool IsRequired(string scope) => scope == Scopes.OpenId;

    public async Task<IReadOnlyList<ScopeInfo>> DescribeAsync(IEnumerable<string> names, CancellationToken ct = default)
    {
        var result = new List<ScopeInfo>();
        foreach (var name in names.Distinct())
        {
            if (BuiltIn.TryGetValue(name, out var b))
            {
                result.Add(new ScopeInfo(name, b.Name, b.Description, IsRequired(name)));
                continue;
            }

            var scope = await scopes.FindByNameAsync(name, ct);
            result.Add(scope is null
                ? new ScopeInfo(name, name, null, false)
                : new ScopeInfo(name,
                    await scopes.GetLocalizedDisplayNameAsync(scope, ct) ?? name,
                    await scopes.GetLocalizedDescriptionAsync(scope, ct),
                    false));
        }

        // openid first, then the rest in request order.
        return [.. result.OrderBy(s => s.Required ? 0 : 1)];
    }
}
