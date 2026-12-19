namespace AspireIdp.Identity.ViewModels;

public sealed record ScopeInfo(string Name, string DisplayName, string? Description, bool Required);

public sealed class ConsentViewModel
{
    public required string ApplicationName { get; init; }
    public string? UserName { get; init; }
    public required IReadOnlyList<ScopeInfo> Scopes { get; init; }
    /// <summary>Original request parameters, re-posted on accept/deny.</summary>
    public required IEnumerable<KeyValuePair<string, string?>> Parameters { get; init; }
    /// <summary>The request asked for refresh tokens (offline_access).</summary>
    public bool OfflineAccess { get; init; }
}

public sealed class VerifyViewModel
{
    public string? ApplicationName { get; init; }
    public IReadOnlyList<ScopeInfo> Scopes { get; init; } = [];
    public string? UserCode { get; init; }
    public string? Error { get; init; }
    public string? ErrorDescription { get; init; }
}
