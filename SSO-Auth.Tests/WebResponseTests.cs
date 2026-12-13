using Jellyfin.Plugin.SSO_Auth;
using Xunit;

namespace SSO_Auth.Tests;

/// <summary>
/// Tests for <see cref="WebResponse"/> — the HTML/JS the plugin returns during the auth flow.
/// Pure string generation, no Jellyfin server required.
/// </summary>
public class WebResponseTests
{
    [Fact]
    public void Generator_ComposesAuthUrl_FromModeAndProvider()
    {
        var html = WebResponse.Generator("the-data", "myprovider", "https://jf.example.com", "OID");

        Assert.Contains("https://jf.example.com/sso/OID/Auth/myprovider", html);
        Assert.Contains("the-data", html);
    }

    [Fact]
    public void Generator_NotLinking_EmitsFalseGuard()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "OID", isLinking: false);
        Assert.Contains("if (false)", html);
        Assert.DoesNotContain("if (true)", html);
    }

    [Fact]
    public void Generator_Linking_EmitsTrueGuardAndLinkUrl()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "SAML", isLinking: true);
        Assert.Contains("if (true)", html);
        Assert.Contains("/sso/SAML/Link/p/", html);
    }

    [Fact]
    public void Generator_Linking_ReturnsToLinksInsteadOfSigningInAgain()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "OID", isLinking: true);

        Assert.Contains("window.location.replace('https://jf.example.com/SSOViews/linking')", html);
        Assert.Contains("ok: xhr.status >= 200 && xhr.status < 300", html);
    }

    [Fact]
    public void Generator_Linking_ShowsTheFailureReasonWithAWayBack()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "OID", isLinking: true);

        Assert.Contains("message: responseMessage(xhr.responseText)", html);
        Assert.Contains("reason.textContent = 'Linking failed'", html);
        Assert.Contains("back.href = 'https://jf.example.com/SSOViews/linking'", html);
    }

    [Fact]
    public void Generator_Linking_WithoutCredentials_ReportsTheFailureInsteadOfSigningIn()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "OID", isLinking: true);

        Assert.Contains("await link(request) || { ok: false, status: 0, message: 'sign in to Jellyfin in this browser first' }", html);
        Assert.DoesNotContain("linked !== undefined", html);
    }

    [Fact]
    public void Generator_Linking_UsesTheCredentialsOfThisServer()
    {
        var html = WebResponse.Generator("d", "p", "https://jf.example.com", "OID", isLinking: true);

        Assert.Contains("await getServerInfo('https://jf.example.com')", html);
        Assert.Contains("s['Id'] === info['Id']", html);
        Assert.DoesNotContain("jfCredentials['Servers'][0]", html);
    }

    [Fact]
    public void Generator_ConvertsUnicodeHostToPunycode()
    {
        var html = WebResponse.Generator("d", "p", "https://exämple.com", "OID");

        // The internationalized domain is converted to its ASCII (punycode) form.
        Assert.Contains("https://xn--exmple-cua.com/sso/OID/Auth/p", html);
        Assert.DoesNotContain("exämple.com", html);
    }

    [Fact]
    public void Generator_DeclaresUtf8()
    {
        Assert.Contains("<head>\n<meta charset='utf-8'>", WebResponse.Generator("d", "p", "https://jf.example.com", "OID").ReplaceLineEndings("\n"));
    }

    [Fact]
    public void LoadingRedirect_DeclaresUtf8()
    {
        Assert.Contains("<head>\n<meta charset='utf-8'>", WebResponse.LoadingRedirect("https://idp.example.com/authorize").ReplaceLineEndings("\n"));
    }

    [Fact]
    public void QuickConnectExpired_MentionsAnotherBrowser()
    {
        Assert.Contains("expired or was opened in another browser", WebResponse.QuickConnectExpired());
    }

    [Fact]
    public void LoadingRedirect_EmitsSpinnerAndRedirect()
    {
        var html = WebResponse.LoadingRedirect("https://idp.example.com/authorize?client_id=abc");

        Assert.Contains("window.location.replace(", html);
        Assert.Contains("http-equiv='refresh'", html);
    }

    [Fact]
    public void LoadingRedirect_EncodesUrl_PreventingBreakout()
    {
        // A URL containing characters that could break out of the HTML/JS context must be encoded.
        var html = WebResponse.LoadingRedirect("https://idp/a?b=1&c=\"x\"");

        // HTML-encoded in the <meta> refresh.
        Assert.Contains("&amp;", html);
        // JSON-encoded in the script: System.Text.Json escapes the quote as ".
        Assert.Contains("\\u0022", html);
        // The raw, unescaped breakout sequence must not appear anywhere.
        Assert.DoesNotContain("c=\"x\"", html);
    }

    [Fact]
    public void QuickConnectForm_PostsBackToItsOwnUrl()
    {
        var html = WebResponse.QuickConnectForm("the-state", "bob");

        Assert.Contains("<form method='post' onsubmit=", html);
        Assert.DoesNotContain("action=", html);
        Assert.Contains("name='state' value='the-state'", html);
        Assert.Contains("name='code'", html);
        Assert.Contains("<strong>bob</strong>", html);
    }

    [Fact]
    public void QuickConnectForm_EncodesUsernameAndState()
    {
        var html = WebResponse.QuickConnectForm("s'><script>alert(1)</script>", "<script>alert(2)</script>");

        Assert.DoesNotContain("<script>", html);
        Assert.Contains("s&#39;&gt;&lt;script&gt;", html);
        Assert.Contains("&lt;script&gt;alert(2)", html);
    }

    [Fact]
    public void QuickConnectForm_HasNoScript()
    {
        var html = WebResponse.QuickConnectForm("s", "bob");

        Assert.DoesNotContain("<script", html);
    }

    [Fact]
    public void QuickConnectForm_ShowsErrorOnlyWhenGiven()
    {
        var withError = WebResponse.QuickConnectForm("s", "bob", "That code was not accepted.");
        var withoutError = WebResponse.QuickConnectForm("s", "bob");

        Assert.Contains("<p class='sso-error'>That code was not accepted.</p>", withError);
        Assert.DoesNotContain("<p class='sso-error'>", withoutError);
    }

    [Fact]
    public void QuickConnectDone_EncodesUsername()
    {
        var html = WebResponse.QuickConnectDone("<b>bob</b>");

        Assert.Contains("&lt;b&gt;bob&lt;/b&gt;", html);
        Assert.DoesNotContain("<b>bob</b>", html);
    }

    [Fact]
    public void QuickConnectForm_DeclaresUtf8AndDisablesCodeAutofill()
    {
        var html = WebResponse.QuickConnectForm("s", "Дмитрий");

        Assert.Contains("<meta charset='utf-8'>", html);
        Assert.Contains("autocomplete='off'", html);
        Assert.DoesNotContain("one-time-code", html);
    }

    [Fact]
    public void QuickConnectFailed_EncodesReason()
    {
        var html = WebResponse.QuickConnectFailed("<b>refused</b>");

        Assert.Contains("<p class='sso-error'>&lt;b&gt;refused&lt;/b&gt;</p>", html);
    }

    [Fact]
    public void QuickConnectForm_DisablesTheButtonOnSubmit()
    {
        var html = WebResponse.QuickConnectForm("s", "bob");

        Assert.Contains("onsubmit=\"this.querySelector('button').disabled = true\"", html);
    }
}
