using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Federation;
using Microsoft.Extensions.Options;
using OpenIddict.Client;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// The origins of the configured OpenID Connect providers (their issuers and <see cref="FederationOptions.FormActionOrigins"/>)
/// and of the clients' redirect and post-logout URIs. Any https origin while tenant providers are on, or a provider signs in
/// some other way (SAML).
/// </summary>
internal sealed class ConfiguredLoginFormTargets(
    IOptions<TokenServerOptions> options,
    IServiceProvider services,
    IEnumerable<IExternalProviderChallenge> challenges) : ILoginFormTargets
{
    private readonly Lazy<IReadOnlyList<string>?> _origins = new(() => Compute(options.Value, services, challenges));

    public IReadOnlyList<string>? Origins => _origins.Value;

    private static IReadOnlyList<string>? Compute(TokenServerOptions settings, IServiceProvider services, IEnumerable<IExternalProviderChallenge> challenges)
    {
        if (settings.Features.TenantOidc || settings.Features.TenantSaml || challenges.Any())
        {
            return null;
        }

        var registrations = (services.GetService(typeof(IOptions<OpenIddictClientOptions>)) as IOptions<OpenIddictClientOptions>)?.Value.Registrations ?? [];
        var extra = (services.GetService(typeof(IOptions<FederationOptions>)) as IOptions<FederationOptions>)?.Value.FormActionOrigins;
        var configured = registrations.Select(registration => registration.ProviderName).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var extraOrigins = (extra ?? new Dictionary<string, IList<string>>())
            .Where(pair => configured.Contains(pair.Key))
            .SelectMany(pair => pair.Value)
            .Select(value => Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? uri : null);
        return [.. registrations.Select(registration => registration.Issuer)
            .Concat(extraOrigins)
            .Concat(settings.Clients.SelectMany(client => client.RedirectUris.Concat(client.PostLogoutRedirectUris)))
            .OfType<Uri>()
            .Where(uri => uri.IsAbsoluteUri)
            .Select(uri => uri.GetLeftPart(UriPartial.Authority))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.Ordinal)];
    }
}
