using JeffOps.Authentication.Application;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// No ID token on a refresh that doesn't need one (PERF-AUTHN-2a): one that narrows the scope without <c>openid</c> (an access
/// token for one API), or any refresh of a client with <see cref="ClientDefinition.IdentityTokenOnRefresh"/> off. OpenID Connect
/// makes the ID token optional on a refresh; the code exchange keeps giving one. Runs right after OpenIddict chose the tokens.
/// </summary>
internal sealed class RefreshIdentityTokens(IOptionsMonitor<TokenServerOptions> options) : IOpenIddictServerHandler<OpenIddictServerEvents.ProcessSignInContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.ProcessSignInContext>()
            .UseSingletonHandler<RefreshIdentityTokens>()
            .SetOrder(OpenIddictServerHandlers.EvaluateGeneratedTokens.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(OpenIddictServerEvents.ProcessSignInContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.EndpointType != OpenIddictServerEndpointType.Token
            || !context.Request.IsRefreshTokenGrantType()
            || !context.GenerateIdentityToken)
        {
            return default;
        }

        var narrowed = !string.IsNullOrEmpty(context.Request.Scope) && !context.Request.HasScope(Scopes.OpenId);
        var client = options.CurrentValue.Clients.FirstOrDefault(candidate => string.Equals(candidate.ClientId, context.Request.ClientId, StringComparison.Ordinal));
        if (narrowed || client is { IdentityTokenOnRefresh: false })
        {
            context.GenerateIdentityToken = false;
            context.IncludeIdentityToken = false;
        }

        return default;
    }
}
