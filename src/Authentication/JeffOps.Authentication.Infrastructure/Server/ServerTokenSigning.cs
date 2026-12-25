using JeffOps.Authentication.Application;
using JeffOps.Authentication.Infrastructure.Keys;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Which key signs which token (PERF-AUTHN-2). While another provider signs (Key Vault) and
/// <see cref="TokenServerOptions.LocalServerTokenSigning"/> is on, the tokens only this server reads back (refresh tokens,
/// authorization codes, device and user codes) are signed with a key of the database store
/// (<see cref="DatabaseKeyStore.GetServerTokenSigningKeys"/>) instead of one Key Vault call each; they are encrypted too, and
/// each is bound to its row in the token table. Access tokens and ID tokens, which others validate, are pinned to the
/// provider's published key. The local key is never published, never added to the server's signing credentials (so nothing
/// else can pick it), and is accepted only for a token whose signed header names one of those four types and whose payload
/// names no other (<c>token_usage</c>). Tokens of those
/// types signed with the provider's key before the change keep validating: both keys are accepted for them, also while the
/// option is off (so switching it off never refuses a token already issued).
/// </summary>
internal static class ServerTokenSigning
{
    /// <summary>The token types only this server reads back.</summary>
    public static bool IsServerOnly(string? tokenType) => tokenType is
        TokenTypeIdentifiers.RefreshToken
        or TokenTypeIdentifiers.Private.AuthorizationCode
        or TokenTypeIdentifiers.Private.DeviceCode
        or TokenTypeIdentifiers.Private.UserCode;

    /// <summary>The JWT <c>typ</c> headers OpenIddict gives those types.</summary>
    private static readonly HashSet<string> ServerOnlyHeaderTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        JsonWebTokenTypes.Private.RefreshToken,
        JsonWebTokenTypes.Private.AuthorizationCode,
        JsonWebTokenTypes.Private.DeviceCode,
        JsonWebTokenTypes.Private.UserCode,
    };

    /// <summary>The algorithm of the local key.</summary>
    public const string LocalAlgorithm = SecurityAlgorithms.HmacSha512;

    public static void Register(Microsoft.Extensions.DependencyInjection.OpenIddictServerBuilder server)
    {
        server.AddEventHandler(PinSigningCredentials.Descriptor);
        server.AddEventHandler(AcceptServerTokenKeys.Descriptor);
        server.AddEventHandler(GenerateRemotelySignedToken.Descriptor);
    }

    /// <summary>Right after OpenIddict chose the credentials: the local key for server-only tokens, the published key for the rest.</summary>
    internal sealed class PinSigningCredentials(DatabaseKeyStore store, IOptionsMonitor<TokenServerOptions> options) : IOpenIddictServerHandler<OpenIddictServerEvents.GenerateTokenContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
            OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.GenerateTokenContext>()
                .UseSingletonHandler<PinSigningCredentials>()
                .SetOrder(OpenIddictServerHandlers.Protection.AttachSecurityCredentials.Descriptor.Order + 1)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public ValueTask HandleAsync(OpenIddictServerEvents.GenerateTokenContext context)
        {
            ArgumentNullException.ThrowIfNull(context);
            if (IsServerOnly(context.TokenType))
            {
                // Off, or while the database signs everything: OpenIddict's own choice, as before (the provider's key or the
                // database's signing key).
                if (options.CurrentValue.LocalServerTokenSigning && !store.Signs && store.GetServerTokenSigningKeys() is [var local, ..])
                {
                    context.SigningCredentials = new SigningCredentials(local, LocalAlgorithm);
                }
            }
            else if (context.TokenType is TokenTypeIdentifiers.AccessToken or TokenTypeIdentifiers.IdentityToken)
            {
                // Explicitly the published key that signs now: OpenIddict would prefer a symmetric key for access tokens.
                context.SigningCredentials = context.Options.SigningCredentials.FirstOrDefault(credentials => credentials.Key is AsymmetricSecurityKey)
                    ?? throw new InvalidOperationException("No published signing key: access and ID tokens are never signed with a local key.");
            }

            return default;
        }
    }

    /// <summary>
    /// Right after OpenIddict resolved the validation parameters: a token whose signed header names a server-only type may
    /// carry the local key's signature or the published key's (signed before the change); any other token only the published
    /// key's, as before.
    /// </summary>
    internal sealed class AcceptServerTokenKeys(DatabaseKeyStore store) : IOpenIddictServerHandler<OpenIddictServerEvents.ValidateTokenContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
            OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.ValidateTokenContext>()
                .UseSingletonHandler<AcceptServerTokenKeys>()
                .SetOrder(OpenIddictServerHandlers.Protection.ResolveTokenValidationParameters.Descriptor.Order + 1)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public ValueTask HandleAsync(OpenIddictServerEvents.ValidateTokenContext context)
        {
            ArgumentNullException.ThrowIfNull(context);

            // No valid types listed means any type (revocation, introspection): the resolver still limits the local key to a
            // token whose signed header names a server-only type. Client assertions (validated with the client's own keys)
            // and validations of other types only are untouched.
            if (context.TokenValidationParameters is not { } parameters
                || (context.ValidTokenTypes.Count > 0 && !context.ValidTokenTypes.Any(IsServerOnly)))
            {
                return default;
            }

            var published = parameters.IssuerSigningKeys?.ToList() ?? [];
            var resolve = parameters.IssuerSigningKeyResolver;
            parameters.IssuerSigningKeyResolver = (token, securityToken, kid, validationParameters) =>
            {
                var keys = resolve?.Invoke(token, securityToken, kid, validationParameters)?.ToList() ?? Matching(published, kid);
                if (MayCarryLocalSignature(securityToken))
                {
                    var local = store.GetServerTokenSigningKeys();
                    return [.. Matching(local, kid), .. keys.Count > 0 ? keys : published];
                }

                return keys.Count > 0 ? keys : published;
            };

            return default;
        }

        /// <summary>
        /// A token the local key may have signed: its signed header names a server-only type, and its payload carries no
        /// <c>token_usage</c>, which OpenIddict reads as the type (access or ID token) in place of the header (review L1).
        /// </summary>
        internal static bool MayCarryLocalSignature(SecurityToken securityToken) =>
            securityToken is JsonWebToken { Typ: { } type } token
            && ServerOnlyHeaderTypes.Contains(type)
            && !token.TryGetPayloadValue<object>("token_usage", out _);

        private static List<SecurityKey> Matching(IEnumerable<SecurityKey> keys, string? kid) =>
            kid is null ? [.. keys] : [.. keys.Where(key => string.Equals(key.KeyId, kid, StringComparison.Ordinal))];
    }
}
