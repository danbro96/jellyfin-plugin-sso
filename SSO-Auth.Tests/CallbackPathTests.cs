using Jellyfin.Plugin.SSO_Auth.Api;

namespace SSO_Auth.Tests;

public class CallbackPathTests
{
    [Theory]
    [InlineData("/sso/OID/start/x", false, "/sso/OID/redirect/x")]
    [InlineData("/sso/OID/p/x", false, "/sso/OID/r/x")]
    [InlineData("/sso/OID/p/x", true, "/sso/OID/redirect/x")]
    public void OidCallbackPath(string requestPath, bool isLinking, string expected)
    {
        Assert.Equal(expected, SSOController.OidCallbackPath("x", requestPath, isLinking));
    }

    [Theory]
    [InlineData("/sso/SAML/start/x", false, "/sso/SAML/post/x")]
    [InlineData("/sso/SAML/p/x", false, "/sso/SAML/p/x")]
    [InlineData("/sso/SAML/p/x", true, "/sso/SAML/post/x")]
    public void SamlCallbackPath(string requestPath, bool isLinking, string expected)
    {
        Assert.Equal(expected, SSOController.SamlCallbackPath("x", requestPath, isLinking));
    }
}
