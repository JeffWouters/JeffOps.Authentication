using JeffOps.Authentication.Abstractions.Http;

namespace JeffOps.Authentication.Client.Tests;

public sealed class LocalRedirectTests
{
    [Theory]
    [InlineData("/")]
    [InlineData("/done")]
    [InlineData("/a/b?c=d#e")]
    public void Paths_on_this_site_are_local(string url) => LocalRedirect.IsLocal(url).ShouldBeTrue();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://evil.test/")]
    [InlineData("//evil.test")]
    [InlineData(@"/\evil.test")]
    [InlineData("/\t/evil.test")]
    [InlineData("/\r\n/evil.test")]
    [InlineData("done")]
    public void Anything_a_browser_could_take_off_site_is_not(string? url)
    {
        LocalRedirect.IsLocal(url).ShouldBeFalse();
        LocalRedirect.OrRoot(url).ShouldBe("/");
    }

    [Theory]
    [InlineData("/café", "/caf%C3%A9")]
    [InlineData("/a?q=日本", "/a?q=%E6%97%A5%E6%9C%AC")]
    [InlineData("/😀", "/%F0%9F%98%80")]
    [InlineData("/done?x=%C3%A9", "/done?x=%C3%A9")]
    [InlineData("/%2F%2Fevil.test", "/%2F%2Fevil.test")]
    public void Characters_outside_ascii_are_encoded_so_the_url_fits_a_location_header(string url, string expected)
    {
        LocalRedirect.OrRoot(url).ShouldBe(expected);
        LocalRedirect.OrRoot(LocalRedirect.OrRoot(url)).ShouldBe(expected, "encoding twice changes nothing");
    }
}
