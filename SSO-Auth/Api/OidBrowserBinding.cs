using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace Jellyfin.Plugin.SSO_Auth.Api;

/// <summary>
/// Ties an OpenID flow to the browser that started it, so knowing a state value is not enough to complete a sign-in.
/// </summary>
public static class OidBrowserBinding
{
    private const string CookiePrefix = "jf_sso_";

    /// <summary>
    /// Gets the name of the binding cookie for a flow.
    /// </summary>
    /// <param name="state">The flow's state value.</param>
    /// <returns>The cookie name.</returns>
    public static string CookieName(string state)
    {
        return CookiePrefix + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(state)), 0, 8).ToLowerInvariant();
    }

    /// <summary>
    /// Sets the binding cookie for a flow.
    /// </summary>
    /// <param name="response">The response that starts the flow.</param>
    /// <param name="state">The flow's state value.</param>
    /// <param name="cookiePath">The path the browser sends the cookie on.</param>
    /// <param name="secure">Whether the public URL is HTTPS.</param>
    /// <param name="lifetime">How long the flow stays valid.</param>
    /// <returns>The hash of the cookie value, to store with the flow.</returns>
    public static string Issue(HttpResponse response, string state, string cookiePath, bool secure, TimeSpan lifetime)
    {
        var value = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        response.Cookies.Append(CookieName(state), value, CreateOptions(cookiePath, secure, lifetime));
        return Hash(value);
    }

    /// <summary>
    /// Checks that the request carries the binding cookie issued for a flow.
    /// </summary>
    /// <param name="request">The callback request.</param>
    /// <param name="state">The flow's state value.</param>
    /// <param name="expectedHash">The hash stored with the flow.</param>
    /// <returns>Whether the request comes from the browser that started the flow.</returns>
    public static bool Verify(HttpRequest request, string state, string expectedHash)
    {
        if (string.IsNullOrEmpty(expectedHash)
            || !request.Cookies.TryGetValue(CookieName(state), out var value)
            || string.IsNullOrEmpty(value))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(value)), Encoding.ASCII.GetBytes(expectedHash));
    }

    /// <summary>
    /// Removes the binding cookie for a flow.
    /// </summary>
    /// <param name="response">The callback response.</param>
    /// <param name="state">The flow's state value.</param>
    /// <param name="cookiePath">The path the cookie was issued on.</param>
    /// <param name="secure">Whether the public URL is HTTPS.</param>
    public static void Clear(HttpResponse response, string state, string cookiePath, bool secure)
    {
        response.Cookies.Delete(CookieName(state), CreateOptions(cookiePath, secure, null));
    }

    private static CookieOptions CreateOptions(string cookiePath, bool secure, TimeSpan? lifetime)
    {
        return new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = secure,
            Path = cookiePath,
            MaxAge = lifetime,
            IsEssential = true,
        };
    }

    private static string Hash(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    }
}
