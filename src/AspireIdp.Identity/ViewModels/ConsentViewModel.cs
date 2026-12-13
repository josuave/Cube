namespace AspireIdp.Identity.ViewModels;

public sealed class ConsentViewModel
{
    public required string ApplicationName { get; init; }
    public required string Scope { get; init; }
    /// <summary>Original request parameters, re-posted on accept/deny.</summary>
    public required IEnumerable<KeyValuePair<string, string?>> Parameters { get; init; }
}

public sealed class VerifyViewModel
{
    public string? ApplicationName { get; init; }
    public string? Scope { get; init; }
    public string? UserCode { get; init; }
    public string? Error { get; init; }
    public string? ErrorDescription { get; init; }
}
