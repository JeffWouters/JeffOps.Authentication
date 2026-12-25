using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace JeffOps.Security.AspNetCore;

/// <summary>
/// Reads a URL-encoded form (<c>application/x-www-form-urlencoded</c>) up front and answers one that can't be read (over
/// the field, key or value limits, a body over the size limit, a body cut off) with 400, or the status the server gave it
/// (413), instead of letting it surface as an unhandled exception further on: a 500 with a stack trace of several
/// kilobytes in the log for every anonymous request. Logged as one line at Debug, without the exception. Only the read
/// is guarded; whatever runs after it fails as it would without this middleware.
/// </summary>
/// <remarks>
/// <para>
/// Multipart bodies are not read here: an endpoint may stream them section by section. A host that takes no uploads refuses
/// them (<see cref="MalformedFormOptions.RefuseMultipart"/>).
/// </para>
/// <para>
/// Refusals are cheap but not free: they are limited only by a rate limiter in front of this middleware (a global
/// per-address limiter, <c>UseRateLimiter</c>). A host without one sets no limit on them.
/// </para>
/// <para>
/// Not part of <see cref="SecurityServiceCollectionExtensions.UseJeffOpsSecurity"/>: reading the form consumes the body,
/// so a host that forwards request bodies (a BFF's API proxy, YARP) must not run it in front of those routes.
/// </para>
/// </remarks>
public static partial class MalformedFormExtensions
{
    /// <summary>
    /// Register after rate limiting (a malformed request costs a permit) and before anything that reads a form
    /// (authentication, antiforgery, endpoints).
    /// </summary>
    public static IApplicationBuilder UseJeffOpsMalformedForms(this IApplicationBuilder app, Action<MalformedFormOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(app);

        var options = new MalformedFormOptions();
        configure?.Invoke(options);
        var logger = app.ApplicationServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(MalformedFormExtensions).FullName!);
        return app.Use(async (context, next) =>
        {
            if (options.RefuseMultipart && IsMultipartForm(context.Request))
            {
                // Not read at all: no route of the host takes one, and a cut-off one would fail wherever it is read.
                Log.RefusedMultipart(logger);
                context.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
                context.Response.Headers.CacheControl = "no-store";
                return;
            }

            if (IsUrlEncodedForm(context.Request))
            {
                switch (await ReadFormAsync(context).ConfigureAwait(false))
                {
                    case Aborted:
                        Log.Aborted(logger);
                        return;
                    case { } status:
                        Log.Refused(logger, status);

                        // Nothing is written yet: the headers middleware before this one set (security, CORS) stay.
                        context.Response.StatusCode = status;
                        context.Response.Headers.CacheControl = "no-store";
                        return;
                }
            }

            await next(context).ConfigureAwait(false);
        });
    }

    /// <summary>
    /// Reads the request's form: null when it was read, otherwise the status to refuse it with, or <see cref="Aborted"/>
    /// when the client went away. The form is kept on the request, so later readers get it without reading the body again.
    /// </summary>
    internal static async Task<int?> ReadFormAsync(HttpContext context)
    {
        var aborted = context.RequestAborted;
        try
        {
            await context.Request.ReadFormAsync(aborted).ConfigureAwait(false);
            return null;
        }
        catch (Exception exception) when (aborted.IsCancellationRequested && exception is OperationCanceledException or IOException)
        {
            return Aborted;
        }
        catch (BadHttpRequestException exception)
        {
            return exception.StatusCode;
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            return StatusCodes.Status400BadRequest;
        }
    }

    private static bool IsUrlEncodedForm(HttpRequest request) => HasMediaType(request, "application/x-www-form-urlencoded");

    private static bool IsMultipartForm(HttpRequest request) => HasMediaType(request, "multipart/form-data");

    private static bool HasMediaType(HttpRequest request, string mediaType) =>
        MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
        && type.MediaType.Equals(mediaType, StringComparison.OrdinalIgnoreCase);

    /// <summary>The client went away while its form was read: nothing to answer.</summary>
    internal const int Aborted = 0;

    private static partial class Log
    {
        [LoggerMessage(EventId = 9401, Level = LogLevel.Debug, Message = "Refused an unreadable form with {Status}.")]
        public static partial void Refused(ILogger logger, int status);

        [LoggerMessage(EventId = 9402, Level = LogLevel.Debug, Message = "The client went away while its form was read.")]
        public static partial void Aborted(ILogger logger);

        [LoggerMessage(EventId = 9403, Level = LogLevel.Debug, Message = "Refused a multipart form with 415: this host takes none.")]
        public static partial void RefusedMultipart(ILogger logger);
    }
}

/// <summary>Options of <see cref="MalformedFormExtensions.UseJeffOpsMalformedForms"/>.</summary>
public sealed class MalformedFormOptions
{
    /// <summary>
    /// Answers 415 to every <c>multipart/form-data</c> request without reading its body. For a host with no route that
    /// takes an upload: a multipart body is otherwise read wherever a route reads its form, unguarded. Default: false.
    /// </summary>
    public bool RefuseMultipart { get; set; }
}
