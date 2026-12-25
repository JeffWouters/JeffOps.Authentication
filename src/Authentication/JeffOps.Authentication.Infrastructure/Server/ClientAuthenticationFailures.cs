using JeffOps.Authentication.Application;
using Microsoft.AspNetCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Every answer of <c>invalid_client</c>, from any endpoint (an unknown client, a wrong secret, a bad or replayed assertion), is a
/// security event (AZ-3): <see cref="SecurityEvents.ClientAuthenticationFailed"/>, with the client id only when it is a
/// configured one.
/// </summary>
internal static class ClientAuthenticationFailures
{
    public static void Register(OpenIddictServerBuilder server) =>
        server.AddEventHandler<OpenIddictServerEvents.ProcessErrorContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (!string.Equals(context.Error, Errors.InvalidClient, StringComparison.Ordinal)
                    || context.Transaction.GetHttpRequest()?.HttpContext.RequestServices is not { } services)
                {
                    return default;
                }

                var options = services.GetRequiredService<IOptions<TokenServerOptions>>().Value;
                SecurityEvents.ClientAuthenticationFailed(
                    SecurityEvents.Logger(services.GetRequiredService<ILoggerFactory>()),
                    SecurityEvents.KnownClient(options, context.Request?.ClientId),
                    context.EndpointType.ToString());
                return default;
            })
            .SetOrder(int.MinValue + 100_000)
            .SetType(OpenIddictServerHandlerType.Custom));
}
