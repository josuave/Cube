using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AspireIdp.Identity.Security;

/// <summary>
/// One certificate source. Exactly one of <see cref="Path"/>, <see cref="Base64"/> or
/// <see cref="Thumbprint"/> should be set.
/// </summary>
public sealed class CertificateSource
{
    /// <summary>Path to a PFX/PKCS#12 file (e.g. a mounted Kubernetes/Key Vault secret).</summary>
    public string? Path { get; set; }

    /// <summary>Base64-encoded PFX (handy for env vars / secret stores).</summary>
    public string? Base64 { get; set; }

    public string? Password { get; set; }

    /// <summary>Thumbprint of a certificate in the OS certificate store.</summary>
    public string? Thumbprint { get; set; }
    public StoreName StoreName { get; set; } = StoreName.My;
    public StoreLocation StoreLocation { get; set; } = StoreLocation.CurrentUser;
}

/// <summary>
/// Bound from the <c>Certificates</c> config section. Each list may hold several certificates:
/// OpenIddict signs/encrypts with the newest valid one and publishes all of them in the JWKS,
/// so key rotation is "add the new cert, wait for caches to expire, remove the old one".
/// </summary>
public sealed class CertificateOptions
{
    public const string Section = "Certificates";

    public List<CertificateSource> Signing { get; set; } = [];
    public List<CertificateSource> Encryption { get; set; } = [];
}

public static class CertificateLoader
{
    public static X509Certificate2 Load(CertificateSource source)
    {
        if (!string.IsNullOrWhiteSpace(source.Path))
        {
            return X509CertificateLoader.LoadPkcs12FromFile(source.Path, source.Password,
                X509KeyStorageFlags.EphemeralKeySet);
        }

        if (!string.IsNullOrWhiteSpace(source.Base64))
        {
            return X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(source.Base64), source.Password,
                X509KeyStorageFlags.EphemeralKeySet);
        }

        if (!string.IsNullOrWhiteSpace(source.Thumbprint))
        {
            using var store = new X509Store(source.StoreName, source.StoreLocation);
            store.Open(OpenFlags.ReadOnly);
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, source.Thumbprint, validOnly: false);
            return matches.Count > 0
                ? matches[0]
                : throw new InvalidOperationException($"Certificate {source.Thumbprint} not found in {source.StoreLocation}/{source.StoreName}.");
        }

        throw new InvalidOperationException("A certificate source must set Path, Base64 or Thumbprint.");
    }

    /// <summary>Creates a self-signed RSA certificate suitable for OpenIddict signing or encryption.</summary>
    public static X509Certificate2 CreateSelfSigned(string subject, bool signing, TimeSpan lifetime)
    {
        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest($"CN={subject}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            signing ? X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.KeyEncipherment, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-5), now.Add(lifetime));
    }

    /// <summary>
    /// <c>dotnet run --project src/AspireIdp.Identity -- generate-certs [dir] [password]</c>
    /// writes signing.pfx and encryption.pfx for use outside Development.
    /// </summary>
    public static int GenerateCommand(string[] args)
    {
        var dir = args.Length > 1 ? args[1] : "certs";
        var password = args.Length > 2 ? args[2] : Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        Directory.CreateDirectory(dir);
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd");

        foreach (var (name, signing) in new[] { ("signing", true), ("encryption", false) })
        {
            using var cert = CreateSelfSigned($"AspireIdp {name} {stamp}", signing, TimeSpan.FromDays(365 * 2));
            var path = System.IO.Path.Combine(dir, $"{name}-{stamp}.pfx");
            File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx, password));
            Console.WriteLine($"{name,-10} {path}  thumbprint={cert.Thumbprint}  expires={cert.NotAfter:yyyy-MM-dd}");
        }

        Console.WriteLine($"password   {password}");
        Console.WriteLine("Configure via Certificates__Signing__0__Path / __Password and Certificates__Encryption__0__Path / __Password.");
        return 0;
    }
}
