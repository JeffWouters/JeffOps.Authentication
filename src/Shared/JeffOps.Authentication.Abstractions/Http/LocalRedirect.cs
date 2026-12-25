using System.Text;

namespace JeffOps.Authentication.Abstractions.Http;

/// <summary>
/// Return URLs after sign-in and sign-out: only paths on this site are honoured, so a crafted link can't turn sign-in into
/// an open redirect.
/// </summary>
public static class LocalRedirect
{
    /// <summary>
    /// Whether <paramref name="url"/> is a path on this site: it starts with a single <c>/</c>, is not protocol-relative
    /// (<c>//host</c>, <c>/\host</c>) and holds no control characters (browsers drop tabs and newlines from a Location
    /// header, so <c>/%09/evil.test</c> would become <c>//evil.test</c>).
    /// </summary>
    public static bool IsLocal(string? url) =>
        !string.IsNullOrEmpty(url)
        && url[0] == '/'
        && (url.Length == 1 || (url[1] != '/' && url[1] != '\\'))
        && !url.Any(char.IsControl);

    /// <summary>
    /// <paramref name="url"/> when it is local, otherwise <c>/</c>. Characters outside ASCII are percent-encoded (UTF-8), so
    /// the result can go into a Location header as it is: <c>/café</c> becomes <c>/caf%C3%A9</c>, the same page. Raw, the
    /// server refuses the header and the request fails with an unhandled exception.
    /// </summary>
    public static string OrRoot(string? url) => IsLocal(url) ? EncodeNonAscii(url!) : "/";

    private static string EncodeNonAscii(string url)
    {
        if (Ascii.IsValid(url))
        {
            return url;
        }

        var encoded = new StringBuilder(url.Length + 16);
        Span<byte> bytes = stackalloc byte[4];
        foreach (var rune in url.EnumerateRunes())
        {
            if (rune.IsAscii)
            {
                encoded.Append((char)rune.Value);
                continue;
            }

            var length = rune.EncodeToUtf8(bytes);
            foreach (var value in bytes[..length])
            {
                encoded.Append('%').Append(value.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return encoded.ToString();
    }
}
