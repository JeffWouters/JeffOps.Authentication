namespace JeffOps.Authentication.Application.Federation;

/// <summary>
/// A sign-in asked of the provider without showing the user anything (<c>prompt=none</c>): only for a client that asked
/// with <c>prompt=none</c> for authentication contexts (<see cref="AuthenticationContexts"/>) the user's sign-in lacks, and
/// only of the provider that sign-in came through. The provider answers straight away: with the contexts, when its own
/// session already satisfies them, or with an error the client gets (<c>interaction_required</c>), so it can show a sign-in
/// itself. A silent sign-in only adds to the sign-in the browser already has: it never signs in another user, never creates
/// an account, and never makes the sign-in count as fresh (<c>prompt=login</c> and <c>max_age</c> stay interactive).
/// </summary>
/// <remarks>The parameter marks the return URL of the attempt; it only ever ends it (an error for the client) and grants nothing.</remarks>
public static class SilentSignIn
{
    /// <summary>The return URL parameter marking a silent sign-in.</summary>
    public const string Parameter = "jeffops_silent";

    /// <summary>The parameter's value.</summary>
    public const string Value = "1";

    /// <summary>The error of a silent answer that doesn't add to the browser's sign-in (another login, no sign-in, no account).</summary>
    public const string Refused = "silent_sign_in_refused";

    /// <summary>
    /// Whether a local return URL is that of a silent sign-in: the marker with <c>prompt=none</c> alone, and nothing that asks for
    /// a fresh sign-in (<c>max_age</c>, <see cref="FreshSignIn.Parameter"/>). A fresh sign-in is never asked for silently, so the
    /// marker next to one is ignored.
    /// </summary>
    public static bool RequestedIn(string? returnUrl) =>
        string.Equals(ReturnUrlQuery.Value(returnUrl, Parameter), Value, StringComparison.Ordinal)
        && ReturnUrlQuery.Values(returnUrl, "prompt") is [var prompt] && string.Equals(prompt, "none", StringComparison.Ordinal)
        && ReturnUrlQuery.Value(returnUrl, "max_age") is null
        && ReturnUrlQuery.Value(returnUrl, FreshSignIn.Parameter) is null;
}
