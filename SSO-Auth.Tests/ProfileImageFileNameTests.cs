using Jellyfin.Plugin.SSO_Auth.Api;

namespace SSO_Auth.Tests;

public class ProfileImageFileNameTests
{
    [Theory]
    [InlineData("image/png", "profile.png")]
    [InlineData("image/png; charset=binary", "profile.png")]
    [InlineData("image/jpeg", "profile.jpg")]
    [InlineData("image/x-made-up", "profile.x-made-up")]
    public void UsesADottedExtensionForTheContentType(string contentType, string expected)
    {
        Assert.Equal(expected, SSOController.ProfileImageFileName(contentType));
    }
}
