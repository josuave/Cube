using Microsoft.AspNetCore.Identity;

namespace AspireIdp.Identity.Data;

public class ApplicationUser : IdentityUser
{
    public string? GivenName { get; set; }
    public string? FamilyName { get; set; }
}
