using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;

namespace AspireIdp.Identity.Areas.Admin.Pages;

internal static class AdminHelpers
{
    public static string NewSecret() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    public static IEnumerable<string> Lines(string? text) =>
        (text ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct();
}
