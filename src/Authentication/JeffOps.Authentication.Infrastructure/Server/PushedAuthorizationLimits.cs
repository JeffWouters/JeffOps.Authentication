using System.Text;
using JeffOps.Authentication.Application;
using Microsoft.AspNetCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Bounds on what a pushed authorization request (RFC 9126) may store (docs/DESIGN.md D32). Its parameters are kept in the
/// token store until the request is used or expires, and whoever names a client that may push can push: so the parameters
/// together and <c>state</c> are bounded (<see cref="PushedAuthorizationOptions"/>, 8 KB and 512 characters by default), and the
/// stored request lives <see cref="RequestTokenLifetime"/>. Larger requests are refused with <c>invalid_request</c> before
/// anything is stored.
/// </summary>
internal static class PushedAuthorizationLimits
{
    /// <summary>How long a pushed request can be used (its <c>request_uri</c>'s <c>expires_in</c>).</summary>
    public static readonly TimeSpan RequestTokenLifetime = TimeSpan.FromSeconds(90);

    public static void Register(OpenIddictServerBuilder server) =>
        server.AddEventHandler<OpenIddictServerEvents.ValidatePushedAuthorizationRequestContext>(handler => handler
            .UseInlineHandler(context =>
            {
                var limits = context.Transaction.GetHttpRequest()?.HttpContext.RequestServices
                    .GetRequiredService<IOptions<TokenServerOptions>>().Value.Par ?? new PushedAuthorizationOptions();

                if (context.Request.State is { } state && state.Length > limits.MaxStateLength)
                {
                    context.Reject(Errors.InvalidRequest, $"The state parameter can't be longer than {limits.MaxStateLength} characters.");
                    return default;
                }

                var size = 0L;
                foreach (var (name, value) in context.Request.GetParameters())
                {
                    size += Encoding.UTF8.GetByteCount(name) + SizeOf(value);
                    if (size > limits.MaxParametersBytes)
                    {
                        context.Reject(Errors.InvalidRequest, $"The request's parameters can't add up to more than {limits.MaxParametersBytes} bytes.");
                        return default;
                    }
                }

                return default;
            })
            // First: nothing else looks at a request that is too large.
            .SetOrder(int.MinValue + 100_000)
            .SetType(OpenIddictServerHandlerType.Custom));

    /// <summary>A value's size: the string itself, or a repeated parameter's values as they are stored (a JSON array).</summary>
    private static int SizeOf(OpenIddict.Abstractions.OpenIddictParameter value) =>
        Encoding.UTF8.GetByteCount(value.ToString() ?? string.Empty);
}
