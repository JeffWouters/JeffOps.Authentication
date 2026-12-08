using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace JeffOps.Authentication.Endpoints.Features.Federation;

/// <summary>
/// Brings a provider's answer in the fragment (<c>response_mode=fragment</c>) to the federation callback: the browser never
/// sends the fragment, so this page's script posts its parameters to the callback (same origin), and the URL loses them.
/// Its policy runs this one script only (by hash); its form may go to this server and, through the callback's redirects, on.
/// </summary>
internal static class FragmentAnswer
{
    internal const string Script =
        "(function(){var f=document.createElement('form');f.method='post';f.action=location.pathname;"
        + "new URLSearchParams(location.hash.slice(1)).forEach(function(v,k){var i=document.createElement('input');"
        + "i.type='hidden';i.name=k;i.value=v;f.appendChild(i);});"
        + "history.replaceState(null,'',location.pathname);document.body.appendChild(f);f.submit();})();";

    internal static readonly string ContentSecurityPolicy =
        $"default-src 'none'; script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script)))}'; "
        + "form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'";

    private const string Html =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signing in</title></head><body>"
        + "<noscript>Signing in needs JavaScript.</noscript><script>" + Script + "</script></body></html>";

    public static IResult Page(HttpContext context)
    {
        context.Response.Headers.ContentSecurityPolicy = ContentSecurityPolicy;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        // OpenIddict's error passthrough has already marked the bare request 400 (no state); the page itself is fine.
        return Results.Content(Html, "text/html", Encoding.UTF8, StatusCodes.Status200OK);
    }
}
