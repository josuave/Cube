var builder = DistributedApplication.CreateBuilder(args);

// Shared secrets. Dev defaults live in appsettings.Development.json; override via user-secrets.
var webClientSecret = builder.AddParameter("web-client-secret", secret: true);
var resourceServerSecret = builder.AddParameter("resource-server-secret", secret: true);

var postgres = builder.AddPostgres("postgres")
    .WithDataVolume()
    .WithPgAdmin()
    .WithLifetime(ContainerLifetime.Persistent);

var identityDb = postgres.AddDatabase("identitydb");

var idp = builder.AddDotnetProject("idp", "../AspireIdp.Identity/AspireIdp.Identity.csproj")
    .WithReference(identityDb)
    .WaitFor(identityDb)
    .WithEnvironment("Clients__Web__Secret", webClientSecret)
    .WithEnvironment("Clients__ResourceServer__Secret", resourceServerSecret)
    .WithExternalHttpEndpoints();

var idpUrl = idp.GetEndpoint("https");

var api = builder.AddDotnetProject("api", "../AspireIdp.Api/AspireIdp.Api.csproj")
    .WithEnvironment("Identity__Authority", idpUrl)
    .WithEnvironment("Identity__ClientSecret", resourceServerSecret)
    .WaitFor(idp);

var web = builder.AddDotnetProject("web", "../AspireIdp.WebClient/AspireIdp.WebClient.csproj")
    .WithEnvironment("Identity__Authority", idpUrl)
    .WithEnvironment("Identity__ClientSecret", webClientSecret)
    .WithReference(api)
    .WaitFor(idp)
    .WithExternalHttpEndpoints();

// The IdP registers the web client's redirect URIs at startup, so it needs the client's URL.
idp.WithEnvironment("Clients__Web__BaseUrl", web.GetEndpoint("https"));

builder.Build().Run();
