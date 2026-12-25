namespace JeffOps.Authentication.Application.Federation;

/// <summary>
/// Where a form on the sign-in pages may end up, for their <c>form-action</c> (AUTHN-21): browsers apply it to every redirect
/// after the post too, so a sign-in passes through the providers' authorization endpoints and lands on a client's redirect
/// URI. Without tenant providers (whose hosts each tenant chooses) that is a short list of origins.
/// </summary>
public interface ILoginFormTargets
{
    /// <summary>The origins besides this server's own; null when any https origin may be one (tenant providers, SAML).</summary>
    IReadOnlyList<string>? Origins { get; }
}
