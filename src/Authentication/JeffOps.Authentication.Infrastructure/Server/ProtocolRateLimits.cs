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
/// Rate limits of the protocol endpoints (docs/DESIGN.md D28, <see cref="RateLimitOptions"/>): per client address and per
/// client, checked first, before a client secret is hashed or anything is read from the database. Discovery and the key
/// set aren't limited (they are cacheable and cheap). A refused request gets 429 with <c>Retry-After</c>.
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
                    await TooManyAsync(response, wait).ConfigureAwait(false);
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

                if (!options.Enabled
                    || ClientIdOf(http, form) is not { } clientId
                    || limiter.TryAcquire(options.ProtocolPerClient, RateLimitPartitions.For("protocol-client", clientId), out wait))
                {
                    return;
                }

                await TooManyAsync(response, wait).ConfigureAwait(false);
                context.HandleRequest();
            })
            // Once the endpoint is known, before anything reads the request.
            .SetOrder(OpenIddictServerHandlers.InferEndpointType.Descriptor.Order + 500)
            .SetType(OpenIddictServerHandlerType.Custom));

    private const int Aborted = 0;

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