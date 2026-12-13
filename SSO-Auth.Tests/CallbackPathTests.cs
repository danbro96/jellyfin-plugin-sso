using Jellyfin.Plugin.SSO_Auth.Api;

namespace SSO_Auth.Tests;

public class CallbackPathTests
{
    [Theory]
    [InlineData("/sso/OID/start/authentik", true)]
    [InlineData("/SSO/OID/Start/authentik", true)]
    [InlineData("/sso/OID/p/authentik", false)]
    [InlineData("/sso/SAML/start/okta", true)]
    [InlineData("/sso/SAML/p/okta", false)]
    public void LoginFollowsTheRequestedPath(string requestPath, bool expected)
    {
        Assert.Equal(expected, SSOController.UsesDescriptiveCallbackPath(requestPath, isLinking: false));
    }

    [Theory]
    [InlineData("/sso/OID/start/authentik")]
    [InlineData("/sso/OID/p/authentik")]
    [InlineData("/sso/SAML/start/okta")]
    [InlineData("/sso/SAML/p/okta")]
    public void LinkingAlwaysUsesTheDescriptivePath(string requestPath)
    {
        Assert.True(SSOController.UsesDescriptiveCallbackPath(requestPath, isLinking: true));
    }
}
