using Microsoft.AspNetCore.Http;

namespace JeffOps.Authentication.LocalAccounts.Endpoints;

/// <summary>
/// Reading the hosted pages' forms: a request that isn't a form, or a form that can't be read, is the client's mistake
/// (400, or 413), never an unhandled exception (a 500 with a stack trace in the log for every request).
/// </summary>
internal static class LocalAccountForms
{
    /// <summary>The client went away while its form was read: nothing to answer.</summary>
    public const int Aborted = 0;

    /// <summary>
    /// The request's form, or the answer to refuse it with: 400 when it isn't a form or can't be read, the server's status
    /// (413) when it is too large, nothing when the client went away.
    /// </summary>
    public static async ValueTask<(IFormCollection? Form, IResult? Refusal)> RequiredFormAsync(HttpRequest request)
    {
        if (!request.HasFormContentType)
        {
            return (null, TypedResults.BadRequest());
        }

        var (form, unreadable) = await ReadFormAsync(request).ConfigureAwait(false);
        return unreadable switch
        {
            null => (form, null),
            Aborted => (null, Results.Empty),
            var status => (null, Results.StatusCode(status.Value)),
        };
    }

    /// <summary>
    /// The request's form (null when it has none), or the status to refuse it with when it can't be read
    /// (<see cref="Aborted"/>: the client went away). Only the read itself is guarded: an <see cref="IOException"/> here is
    /// a body cut off, not a failure elsewhere.
    /// </summary>
    public static async ValueTask<(IFormCollection? Form, int? Unreadable)> ReadFormAsync(HttpRequest request)
    {
        if (!request.HasFormContentType)
        {
            return (null, null);
        }

        var aborted = request.HttpContext.RequestAborted;
        try
        {
            return (await request.ReadFormAsync(aborted).ConfigureAwait(false), null);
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
}
