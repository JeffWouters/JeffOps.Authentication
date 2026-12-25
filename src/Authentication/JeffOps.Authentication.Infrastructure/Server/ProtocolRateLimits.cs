using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Server;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Rate limits of the protocol endpoints (docs/DESIGN.md D28, D34, <see cref="RateLimitOptions"/>): per client address first,
/// before a client secret is hashed or anything is read from the database; then per client for a confidential client whose
/// credentials were verified, and per client and address for every other request that names a client. Discovery and the key
/// set aren't limited (they are cacheable and cheap). A refused request gets 429 with <c>Retry-After</c>; refusals are logged
/// as counts, once per window and limit (<see cref="RateLimitRefusals"/>).
/// </summary>
internal static class ProtocolRateLimits
{
    public static void Register(OpenIddictServerBuilder server) =>
        server.AddEventHandler<OpenIddictServerEvents.ProcessRequestContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                if (context.EndpointType is OpenIddictServerEndpointType.Unknown or OpenIddictServerEndpointType.Configuration or OpenIddictServerEndpointType.JsonWebKeySet
                    || context.Transaction.GetHttpRequest() is not { } http)
                {
                    return;
                }

                var services = http.HttpContext.RequestServices;
                var options = services.GetRequiredService<IOptions<RateLimitOptions>>().Value;
                var limiter = services.GetRequiredService<RequestRateLimiter>();
                var response = http.HttpContext.Response;

                // The address first, before the body is read: a malformed request costs a permit like any other.
                var wait = TimeSpan.Zero;
                if (options.Enabled && !limiter.TryAcquire(options.ProtocolPerAddress, RateLimitPartitions.For("protocol-address", ClientAddressPartition.Key(http.HttpContext.Connection.RemoteIpAddress)), out wait))
                {
                    await TooManyAsync(response, wait, "protocol-address", options.ProtocolPerAddress).ConfigureAwait(false);
                    context.HandleRequest();
                    return;
                }

                // A form that can't be read (over the field, key or value limits, too large, cut off) is the client's
                // mistake, answered as such, with the limits on or off. Unhandled, it is a 500 with a stack trace in the
                // log for every request.
                var (form, unreadable) = await ReadFormAsync(http).ConfigureAwait(false);
                if (unreadable == Aborted)
                {
                    // The client went away mid-body: nothing to answer, nothing to log.
                    context.HandleRequest();
                    return;
                }

                if (unreadable is { } status)
                {
                    response.StatusCode = status;
                    response.Headers.CacheControl = "no-store";
                    await response.WriteAsJsonAsync(
                        new Dictionary<string, string> { ["error"] = "invalid_request", ["error_description"] = "The request body can't be read." },
                        http.HttpContext.RequestAborted).ConfigureAwait(false);
                    context.HandleRequest();
                    return;
                }

                if (!options.Enabled || ClientIdOf(http, form) is not { } clientId)
                {
                    return;
                }

                // Only a configured client gets partitions of its own: any other name (unknown, or longer than any client id)
                // counts as "unknown", so a request can't make the limiter keep a key of its choosing, megabytes long.
                var client = clientId.Length <= MaxClientIdLength
                    ? Application.Federation.ClientProviders.Find(services.GetRequiredService<IOptions<Application.TokenServerOptions>>().Value, clientId)
                    : null;
                var partition = client is null ? UnknownClient : clientId;

                // Every request naming a client counts per client and address, whatever credentials it carries, so callers
                // elsewhere can't lock everyone out of a client such as a browser app, and nothing goes uncounted (D34).
                if (!limiter.TryAcquire(options.ProtocolPerClientAddress, RateLimitPartitions.For("protocol-client-address", partition + "\n" + ClientAddressPartition.Key(http.HttpContext.Connection.RemoteIpAddress)), out wait))
                {
                    await TooManyAsync(response, wait, "protocol-client-address", options.ProtocolPerClientAddress).ConfigureAwait(false);
                    context.HandleRequest();
                    return;
                }

                // What a public client's pushed requests and device codes store, from all addresses together: anyone can
                // send them, and each is a row until it is swept (D32, D34).
                if (client is { Kind: Application.ClientKind.Public }
                    && context.EndpointType is OpenIddictServerEndpointType.PushedAuthorization or OpenIddictServerEndpointType.DeviceAuthorization
                    && !limiter.TryAcquire(options.StoringPerPublicClient, RateLimitPartitions.For("protocol-storing-client", clientId), out wait))
                {
                    await TooManyAsync(response, wait, "protocol-storing-client", options.StoringPerPublicClient).ConfigureAwait(false);
                    context.HandleRequest();
                    return;
                }

                // A confidential client presenting credentials where OpenIddict authenticates clients also counts in its own
                // bucket, once they are verified (below): naming it, or sending a header, doesn't use up its permits.
                if (client is { Kind: Application.ClientKind.Confidential } && AuthenticatesClients(context.EndpointType) && PresentsCredentials(http, form))
                {
                    context.Transaction.Properties[PendingClientProperty] = clientId;
                }
            })
            // Once the endpoint is known, before anything reads the request.
            .SetOrder(OpenIddictServerHandlers.InferEndpointType.Descriptor.Order + 500)
            .SetType(OpenIddictServerHandlerType.Custom));

    /// <summary>
    /// The per-client limit of a confidential client, counted once its credentials are verified (a secret or an assertion),
    /// so only the client itself uses up its permits.
    /// </summary>
    public static void RegisterAuthenticatedClients(OpenIddictServerBuilder server) =>
        server.AddEventHandler<OpenIddictServerEvents.ProcessAuthenticationContext>(handler => handler
            .UseInlineHandler(async context =>
            {
                // Only on an endpoint that authenticates clients, and only with positive evidence that a secret or an
                // assertion was verified: not rejected, and a secret was checked or an assertion validated.
                if (!context.Transaction.Properties.Remove(PendingClientProperty, out var pending) || pending is not string clientId
                    || context.IsRejected
                    || !AuthenticatesClients(context.EndpointType)
                    || !string.Equals(context.ClientId, clientId, StringComparison.Ordinal)
                    || (string.IsNullOrEmpty(context.ClientSecret) && context.ClientAssertionPrincipal is null)
                    || context.Transaction.GetHttpRequest() is not { } http)
                {
                    return;
                }

                var services = http.HttpContext.RequestServices;
                var options = services.GetRequiredService<IOptions<RateLimitOptions>>().Value;
                if (services.GetRequiredService<RequestRateLimiter>().TryAcquire(options.ProtocolPerClient, RateLimitPartitions.For("protocol-client", clientId), out var wait))
                {
                    return;
                }

                await TooManyAsync(http.HttpContext.Response, wait, "protocol-client", options.ProtocolPerClient).ConfigureAwait(false);
                context.HandleRequest();
            })
            // After the client's secret or assertion is verified.
            .SetOrder(OpenIddictServerHandlers.ValidateClientSecret.Descriptor.Order + 500)
            .SetType(OpenIddictServerHandlerType.Custom));

    private const int Aborted = 0;

    private const string PendingClientProperty = ".jeffops_rate_limit_client";

    /// <summary>The endpoints where OpenIddict authenticates the client (a secret or an assertion).</summary>
    private static bool AuthenticatesClients(OpenIddictServerEndpointType endpoint) => endpoint is
        OpenIddictServerEndpointType.Token or OpenIddictServerEndpointType.Introspection or OpenIddictServerEndpointType.Revocation
        or OpenIddictServerEndpointType.PushedAuthorization or OpenIddictServerEndpointType.DeviceAuthorization;

    /// <summary>Longer than any client id this server configures (the validator holds clients to it).</summary>
    internal const int MaxClientIdLength = 200;

    /// <summary>The partition of every request naming a client this server doesn't have.</summary>
    private const string UnknownClient = "\0unknown";

    /// <summary>Whether the request carries client credentials: HTTP Basic, a <c>client_secret</c> or a <c>client_assertion</c>.</summary>
    private static bool PresentsCredentials(HttpRequest http, IFormCollection? form) =>
        AuthenticationHeaderValue.TryParse(http.Headers.Authorization, out var header) && string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase)
        || (form is not null && (!string.IsNullOrEmpty(form["client_secret"]) || !string.IsNullOrEmpty(form["client_assertion"])));

    private static async Task TooManyAsync(HttpResponse response, TimeSpan wait, string limit, RateLimit rateLimit)
    {
        response.HttpContext.RequestServices.GetRequiredService<RateLimitRefusals>().Count(limit, rateLimit.Window);
        await TooManyAsync(response, wait).ConfigureAwait(false);
    }

    private static Task TooManyAsync(HttpResponse response, TimeSpan wait)
    {
        response.StatusCode = StatusCodes.Status429TooManyRequests;
        response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        response.Headers.CacheControl = "no-store";
        return response.WriteAsJsonAsync(
            new Dictionary<string, string> { ["error"] = "temporarily_unavailable", ["error_description"] = "Too many requests. Try again later." },
            response.HttpContext.RequestAborted);
    }

    /// <summary>
    /// The request's form, or the status to refuse it with when it can't be read (<see cref="Aborted"/>: the client went
    /// away). Only the read itself is guarded: an <see cref="IOException"/> here is a body cut off (a truncated multipart),
    /// not a failure elsewhere.
    /// </summary>
    private static async ValueTask<(IFormCollection? Form, int? Unreadable)> ReadFormAsync(HttpRequest http)
    {
        if (!http.HasFormContentType)
        {
            return (null, null);
        }

        var aborted = http.HttpContext.RequestAborted;
        try
        {
            return (await http.ReadFormAsync(aborted).ConfigureAwait(false), null);
        }
        catch (Exception exception) when (aborted.IsCancellationRequested && exception is OperationCanceledException or IOException)
        {
            return (null, Aborted);
        }
        catch (BadHttpRequestException exception)
        {
            return (null, exception.StatusCode);
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            return (null, StatusCodes.Status400BadRequest);
        }
    }

    /// <summary>The client the request names: HTTP Basic credentials, or <c>client_id</c> in the form or query.</summary>
    private static string? ClientIdOf(HttpRequest http, IFormCollection? form)
    {
        if (AuthenticationHeaderValue.TryParse(http.Headers.Authorization, out var header)
            && string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase) && header.Parameter is { Length: > 0 and < 1024 } basic)
        {
            try
            {
                var credentials = Encoding.UTF8.GetString(Convert.FromBase64String(basic));
                var separator = credentials.IndexOf(':', StringComparison.Ordinal);
                if (separator > 0)
                {
                    return Uri.UnescapeDataString(credentials[..separator]);
                }
            }
            catch (FormatException)
            {
                return null;
            }
        }

        var clientId = form is not null ? form["client_id"].ToString() : http.Query["client_id"].ToString();
        return string.IsNullOrEmpty(clientId) ? null : clientId;
    }
}