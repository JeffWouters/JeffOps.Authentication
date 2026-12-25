using JeffOps.Authentication.Application;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Runs database initializers (for example migrations) and then creates or updates the configured scopes and clients
/// (docs/DESIGN.md §7.7). Clients follow configuration exactly: a grant removed from configuration is removed from the
/// client, and a client removed from configuration is deleted, with its authorizations and tokens.
/// </summary>
internal sealed partial class AuthenticationStartup(IServiceProvider services, IOptions<TokenServerOptions> options, IHostEnvironment environment, ILogger<AuthenticationStartup> logger) : IHostedService
{
    /// <summary>
    /// Personal access tokens switched off while some are stored: they stop working. One Warning with the count (D33). The
    /// other switched-off grants have no stored data: clients come from configuration, and one with a switched-off grant
    /// fails startup.
    /// </summary>
    private async Task WarnOfStoredPatsAsync(IServiceProvider provider, CancellationToken cancellationToken)
    {
        if (options.Value.Features.PersonalAccessTokens)
        {
            return;
        }

        try
        {
            var count = await provider.GetRequiredService<Persistence.AuthenticationDbContext>().PersonalAccessTokens.CountAsync(cancellationToken).ConfigureAwait(false);
            if (count > 0)
            {
                LogFeatureOffWithData(logger, nameof(TokenServerFeatures.PersonalAccessTokens), count);
            }
        }
#pragma warning disable CA1031 // A check that can't count must not stop startup: it only informs.
        catch (Exception exception) when (exception is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogCheckFailed(logger, exception);
        }
    }

    [LoggerMessage(EventId = 8806, Level = LogLevel.Warning, Message = "feature_off_with_data feature={Feature} rows={Rows}")]
    private static partial void LogFeatureOffWithData(ILogger logger, string feature, int rows);

    [LoggerMessage(EventId = 8807, Level = LogLevel.Warning, Message = "Counting the data of switched-off features failed.")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception);

    private const int MinimumSecretLength = 32;

    /// <summary>Words that mark a secret copied from a sample or development configuration (such as the reference host's).</summary>
    private static readonly string[] PlaceholderMarkers = ["development", "replace", "changeme", "change-me", "placeholder", "example"];

    /// <summary>How often seeding is tried when another replica seeds the same rows at the same moment.</summary>
    internal const int SeedAttempts = 5;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (var scope = services.CreateAsyncScope())
        {
            foreach (var initializer in scope.ServiceProvider.GetServices<IAuthenticationDatabaseInitializer>())
            {
                await initializer.InitializeAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        // Replicas starting together seed the same scopes and clients: the one that loses a write (OpenIddict's concurrency
        // check, its "already exists" validation, or a unique index on a row the other created) reads again and seeds on what
        // the other wrote (AUTHN-13). A real configuration error fails the same way each time: the last attempt throws it.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await SeedAsync(cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (Exception exception) when (attempt < SeedAttempts && IsConcurrentWrite(exception) && !cancellationToken.IsCancellationRequested)
            {
                LogSeedConflict(logger, attempt);
                await Task.Delay(TimeSpan.FromMilliseconds(100 * attempt + System.Security.Cryptography.RandomNumberGenerator.GetInt32(100)), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal static bool IsConcurrentWrite(Exception exception) =>
        exception is OpenIddictExceptions.ConcurrencyException or OpenIddictExceptions.ValidationException or DbUpdateException
        || (exception.InnerException is { } inner && IsConcurrentWrite(inner));

    [LoggerMessage(EventId = 8808, Level = LogLevel.Information, Message = "Another instance seeded scopes or clients at the same moment (attempt {Attempt}); seeding again.")]
    private static partial void LogSeedConflict(ILogger logger, int attempt);

    private async Task SeedAsync(CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        await SeedScopesAsync(scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>(), cancellationToken).ConfigureAwait(false);

        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        foreach (var client in options.Value.Clients)
        {
            await SeedClientAsync(applications, client, cancellationToken).ConfigureAwait(false);
        }

        await RemoveUnconfiguredClientsAsync(applications, cancellationToken).ConfigureAwait(false);
        await WarnOfStoredPatsAsync(scope.ServiceProvider, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Deletes clients no longer configured: their redirect URIs may now belong to someone else, and their secrets and
    /// refresh tokens must stop working.
    /// </summary>
    private async Task RemoveUnconfiguredClientsAsync(IOpenIddictApplicationManager applications, CancellationToken cancellationToken)
    {
        var configured = options.Value.Clients.Select(client => client.ClientId).ToHashSet(StringComparer.Ordinal);
        var removed = new List<object>();
        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken).ConfigureAwait(false))
        {
            if (await applications.GetClientIdAsync(application, cancellationToken).ConfigureAwait(false) is not { } clientId || !configured.Contains(clientId))
            {
                removed.Add(application);
            }
        }

        foreach (var application in removed)
        {
            await applications.DeleteAsync(application, cancellationToken).ConfigureAwait(false);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task SeedScopesAsync(IOpenIddictScopeManager scopes, CancellationToken cancellationToken)
    {
        var scopesToSeed = options.Value.ApiScopes
            .Select(pair => (pair.Key, (IEnumerable<string>)pair.Value))
            .Append((AccountApi.Scope, [options.Value.AccountAudience]));
        foreach (var (name, audiences) in scopesToSeed)
        {
            var descriptor = new OpenIddictScopeDescriptor { Name = name, DisplayName = name };
            foreach (var audience in audiences.Where(audience => !string.IsNullOrWhiteSpace(audience)))
            {
                descriptor.Resources.Add(audience);
            }

            if (await scopes.FindByNameAsync(name, cancellationToken).ConfigureAwait(false) is { } existing)
            {
                // Written only when configuration changed it: every start of every replica used to rewrite each scope (PERF-AUTHN-12).
                var stored = new OpenIddictScopeDescriptor();
                await scopes.PopulateAsync(stored, existing, cancellationToken).ConfigureAwait(false);
                if (!SameScope(stored, descriptor))
                {
                    await scopes.UpdateAsync(existing, descriptor, cancellationToken).ConfigureAwait(false);
                }
            }
            else
            {
                await scopes.CreateAsync(descriptor, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Whether the stored scope already is what the seeder would write: name, display name, resources, nothing else.</summary>
    internal static bool SameScope(OpenIddictScopeDescriptor stored, OpenIddictScopeDescriptor wanted) =>
        string.Equals(stored.Name, wanted.Name, StringComparison.Ordinal)
        && string.Equals(stored.DisplayName, wanted.DisplayName, StringComparison.Ordinal)
        && string.IsNullOrEmpty(stored.Description)
        && stored.DisplayNames.Count == 0 && stored.Descriptions.Count == 0 && stored.Properties.Count == 0
        && stored.Resources.SetEquals(wanted.Resources);

    private async Task SeedClientAsync(IOpenIddictApplicationManager applications, ClientDefinition client, CancellationToken cancellationToken)
    {
        var descriptor = Describe(client);
        var existing = await applications.FindByClientIdAsync(client.ClientId, cancellationToken).ConfigureAwait(false);
        if (existing is null)
        {
            await applications.CreateAsync(descriptor, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await applications.UpdateAsync(existing, descriptor, cancellationToken).ConfigureAwait(false);
        }
    }

    internal OpenIddictApplicationDescriptor Describe(ClientDefinition client)
    {
        if (string.IsNullOrWhiteSpace(client.ClientId))
        {
            throw new InvalidOperationException("Every configured client needs a ClientId.");
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = client.ClientId,
            DisplayName = client.DisplayName ?? client.ClientId,
            ClientType = client.Kind == ClientKind.Public ? ClientTypes.Public : ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
        };

        if (!string.IsNullOrWhiteSpace(client.JsonWebKeySet))
        {
            descriptor.JsonWebKeySet = Microsoft.IdentityModel.Tokens.JsonWebKeySet.Create(client.JsonWebKeySet);
        }

        if (client.Kind == ClientKind.Confidential && (descriptor.JsonWebKeySet is null || !string.IsNullOrEmpty(client.ClientSecret)))
        {
            if (string.IsNullOrEmpty(client.ClientSecret))
            {
                throw new InvalidOperationException($"Confidential client '{client.ClientId}' needs a ClientSecret.");
            }

            if (!environment.IsDevelopment() && client.ClientSecret.Length < MinimumSecretLength)
            {
                throw new InvalidOperationException(
                    $"The secret of client '{client.ClientId}' is shorter than {MinimumSecretLength} characters. Outside Development, use a generated secret from the secret store.");
            }

            if (!environment.IsDevelopment() && PlaceholderMarkers.Any(marker => client.ClientSecret.Contains(marker, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException(
                    $"The secret of client '{client.ClientId}' is a placeholder from a sample or development configuration. Outside Development, use a generated secret from the secret store.");
            }

            descriptor.ClientSecret = client.ClientSecret;
        }

        foreach (var uri in client.RedirectUris)
        {
            descriptor.RedirectUris.Add(uri);
        }

        foreach (var uri in client.PostLogoutRedirectUris)
        {
            descriptor.PostLogoutRedirectUris.Add(uri);
        }

        var permissions = descriptor.Permissions;
        var grants = client.GrantTypes.Select(grant => grant.Trim()).ToHashSet(StringComparer.Ordinal);

        if (grants.Count > 0)
        {
            permissions.Add(Permissions.Endpoints.Token);
            permissions.Add(Permissions.Endpoints.Revocation);
        }

        if (grants.Contains(GrantTypes.AuthorizationCode))
        {
            permissions.Add(Permissions.Endpoints.Authorization);
            permissions.Add(Permissions.Endpoints.EndSession);
            permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        foreach (var grant in grants.Where(grant => grant != GrantTypes.AuthorizationCode))
        {
            permissions.Add(Permissions.Prefixes.GrantType + grant);
        }

        if (grants.Contains(GrantTypes.DeviceCode))
        {
            permissions.Add(Permissions.Endpoints.DeviceAuthorization);
        }

        // Pushing requests (PAR) is opt-in: a pushed request is stored until it expires, so only clients that push may (D32).
        if (client.PushesAuthorization)
        {
            permissions.Add(Permissions.Endpoints.PushedAuthorization);
            if (client.RequirePushedAuthorization)
            {
                descriptor.Requirements.Add(Requirements.Features.PushedAuthorizationRequests);
            }
        }

        foreach (var scopeName in client.Scopes.Where(scopeName => !string.IsNullOrWhiteSpace(scopeName)).Select(scopeName => scopeName.Trim()))
        {
            permissions.Add(scopeName switch
            {
                Scopes.Email => Permissions.Scopes.Email,
                Scopes.Profile => Permissions.Scopes.Profile,
                Scopes.OpenId => Permissions.Prefixes.Scope + Scopes.OpenId,
                _ => Permissions.Prefixes.Scope + scopeName,
            });
        }

        return descriptor;
    }
}

/// <summary>Prepares the database before clients are seeded, for example by applying migrations.</summary>
public interface IAuthenticationDatabaseInitializer
{
    /// <summary>Brings the database up to date. Runs once at startup, before clients and scopes are seeded.</summary>
    Task InitializeAsync(CancellationToken cancellationToken);
}
