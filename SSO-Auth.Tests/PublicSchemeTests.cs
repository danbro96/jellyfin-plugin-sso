using Jellyfin.Plugin.SSO_Auth.Api;

namespace SSO_Auth.Tests;

public class PublicSchemeTests
{
    [Theory]
    [InlineData("https", "http", "https")]
    [InlineData("http", "https", "http")]
    [InlineData(null, "https", "https")]
    [InlineData(null, "http", "http")]
    [InlineData("", "https", "https")]
    [InlineData("ftp", "http", "http")]
    public void PublicScheme_PrefersAValidOverride(string? schemeOverride, string requestScheme, string expected)
    {
        Assert.Equal(expected, SSOController.PublicScheme(schemeOverride!, requestScheme));
    }
}
