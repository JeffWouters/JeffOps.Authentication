using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JeffOps.Security.AspNetCore;

/// <summary>
/// Answers a form that can't be read (over the field, key or value limits, a body over the size limit, broken multipart)
/// with 400, or the status the server gave it (413), instead of letting it surface as an unhandled exception: a 500 with a
/// stack trace of several kilobytes in the log for every anonymous request. Logged as one line at Debug, without the
/// exception.
/// </summary>
public static partial class MalformedFormExtensions
{
    /// <summary>Register before anything that reads a form (authentication, antiforgery, endpoints).</summary>
    public static IApplicationBuilder UseJeffOpsMalformedForms(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        var logger = app.ApplicationServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(MalformedFormExtensions).FullName!);
        return app.Use(async (context, next) =>
        {
            try
            {
                await next(context).ConfigureAwait(false);
            }
            catch (Exception exception) when (IsUnreadableForm(context, exception))
            {
                var status = exception is BadHttpRequestException { StatusCode: var code } ? code : StatusCodes.Status400BadRequest;
                Log.Refused(logger, status, exception.GetType().Name);
                context.Response.Clear();
                context.Response.StatusCode = status;
                context.Response.Headers.CacheControl = "no-store";
            }
        });
    }

    /// <summary>
    /// The request's form failed to read: a form request, an exception form reading throws, and nothing sent yet. Anything
    /// else stays unhandled.
    /// </summary>
    internal static bool IsUnreadableForm(HttpContext context, Exception exception) =>
        exception is InvalidDataException or BadHttpRequestException
        && !context.Response.HasStarted
        && context.Request.HasFormContentType;

    private static partial class Log
    {
        [LoggerMessage(EventId = 9401, Level = LogLevel.Debug, Message = "Refused an unreadable form with {Status} ({Reason}).")]
        public static partial void Refused(ILogger logger, int status, string reason);
    }
}
