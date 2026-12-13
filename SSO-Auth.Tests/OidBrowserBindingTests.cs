using System;
using System.Linq;
using Jellyfin.Plugin.SSO_Auth.Api;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace SSO_Auth.Tests;

public class OidBrowserBindingTests
{
    private const string Path = "/jellyfin/sso/OID";

    private static (string Hash, SetCookieHeaderValue Cookie) Issue(string state, bool secure = true)
    {
        var context = new DefaultHttpContext();
        var hash = OidBrowserBinding.Issue(context.Response, state, Path, secure, TimeSpan.FromMinutes(5));
        var cookie = SetCookieHeaderValue.Parse(context.Response.Headers.SetCookie.Single());
        return (hash, cookie);
    }

    private static HttpRequest RequestWithCookie(string name, string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = $"{name}={value}";
        return context.Request;
    }

    [Fact]
    public void Issue_SetsHttpOnlyLaxCookieOnTheOidPath()
    {
        var (_, cookie) = Issue("abc");

        Assert.Equal(OidBrowserBinding.CookieName("abc"), cookie.Name.Value);
        Assert.True(cookie.HttpOnly);
        Assert.Equal(Microsoft.Net.Http.Headers.SameSiteMode.Lax, cookie.SameSite);
        Assert.Equal(Path, cookie.Path.Value);
        Assert.Equal(TimeSpan.FromMinutes(5), cookie.MaxAge);
    }

    [Fact]
    public void Issue_SetsSecureOnlyForHttps()
    {
        Assert.True(Issue("abc", secure: true).Cookie.Secure);
        Assert.False(Issue("abc", secure: false).Cookie.Secure);
    }

    [Fact]
    public void Verify_AcceptsTheIssuedCookie()
    {
        var (hash, cookie) = Issue("abc");

        Assert.True(OidBrowserBinding.Verify(RequestWithCookie(cookie.Name.Value!, cookie.Value.Value!), "abc", hash));
    }

    [Fact]
    public void Verify_RejectsMissingCookie()
    {
        var (hash, _) = Issue("abc");

        Assert.False(OidBrowserBinding.Verify(new DefaultHttpContext().Request, "abc", hash));
    }

    [Fact]
    public void Verify_RejectsADifferentValue()
    {
        var (hash, cookie) = Issue("abc");

        Assert.False(OidBrowserBinding.Verify(RequestWithCookie(cookie.Name.Value!, "0000"), "abc", hash));
    }

    [Fact]
    public void Verify_RejectsTheCookieOfAnotherFlow()
    {
        var (hashA, cookieA) = Issue("state-a");
        var (hashB, _) = Issue("state-b");
        var request = RequestWithCookie(cookieA.Name.Value!, cookieA.Value.Value!);

        Assert.False(OidBrowserBinding.Verify(request, "state-b", hashB));
        Assert.False(OidBrowserBinding.Verify(request, "state-b", hashA));
    }

    [Fact]
    public void Verify_RejectsAFlowWithoutABinding()
    {
        var (_, cookie) = Issue("abc");

        Assert.False(OidBrowserBinding.Verify(RequestWithCookie(cookie.Name.Value!, cookie.Value.Value!), "abc", null!));
    }

    [Fact]
    public void CookieName_IsStablePerStateAndDistinctAcrossStates()
    {
        Assert.Equal(OidBrowserBinding.CookieName("abc"), OidBrowserBinding.CookieName("abc"));
        Assert.NotEqual(OidBrowserBinding.CookieName("abc"), OidBrowserBinding.CookieName("abd"));
        Assert.StartsWith("jf_sso_", OidBrowserBinding.CookieName("abc"), StringComparison.Ordinal);
    }

    [Fact]
    public void Clear_ExpiresTheCookieOnTheSamePath()
    {
        var context = new DefaultHttpContext();

        OidBrowserBinding.Clear(context.Response, "abc", Path, secure: true);

        var cookie = SetCookieHeaderValue.Parse(context.Response.Headers.SetCookie.Single());
        Assert.Equal(OidBrowserBinding.CookieName("abc"), cookie.Name.Value);
        Assert.Equal(Path, cookie.Path.Value);
        Assert.True(cookie.Expires < DateTimeOffset.UtcNow);
    }
}
