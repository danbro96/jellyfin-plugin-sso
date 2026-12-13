using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Mime;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Duende.IdentityModel.OidcClient;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.SSO_Auth.Config;
using Jellyfin.Plugin.SSO_Auth.Helpers;
using MediaBrowser.Common.Api;
using MediaBrowser.Common.Extensions;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Net;
using MediaBrowser.Controller.Providers;
using MediaBrowser.Controller.QuickConnect;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.SSO_Auth.Api;

/// <summary>
/// The sso api controller.
/// </summary>
[ApiController]
[Route("[controller]")]
public class SSOController : ControllerBase
{
    private readonly IUserManager _userManager;
    private readonly ISessionManager _sessionManager;
    private readonly IAuthorizationContext _authContext;
    private readonly ILogger<SSOController> _logger;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IProviderManager _providerManager;
    private readonly IServerConfigurationManager _serverConfigurationManager;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IQuickConnect _quickConnect;
    private static readonly OidStateStore StateManager = OidStateStore.Instance;

    /// <summary>
    /// Initializes a new instance of the <see cref="SSOController"/> class.
    /// </summary>
    /// <param name="logger">Instance of the <see cref="ILogger{SSOController}"/> interface.</param>
    /// <param name="loggerFactory">Instance of the <see cref="ILoggerFactory"/> interface.</param>
    /// <param name="sessionManager">Instance of the <see cref="ISessionManager"/> interface.</param>
    /// <param name="authContext">Instance of the <see cref="IAuthorizationContext"/> interface.</param>
    /// <param name="userManager">Instance of the <see cref="IUserManager"/> interface.</param>
    /// <param name="cryptoProvider">Instance of the <see cref="ICryptoProvider"/> interface.</param>
    /// <param name="providerManager">Instance of the <see cref="IProviderManager"/> interface.</param>
    /// <param name="httpClientFactory">Instance of the <see cref="IHttpClientFactory"/> interface.</param>
    /// <param name="serverConfigurationManager">Instance of the <see cref="IServerConfigurationManager"/> interface.</param>
    /// <param name="quickConnect">Instance of the <see cref="IQuickConnect"/> interface.</param>
    public SSOController(
        ILogger<SSOController> logger,
        ILoggerFactory loggerFactory,
        ISessionManager sessionManager,
        IUserManager userManager,
        IAuthorizationContext authContext,
        ICryptoProvider cryptoProvider,
        IProviderManager providerManager,
        IHttpClientFactory httpClientFactory,
        IServerConfigurationManager serverConfigurationManager,
        IQuickConnect quickConnect)
    {
        _sessionManager = sessionManager;
        _userManager = userManager;
        _authContext = authContext;
        _cryptoProvider = cryptoProvider;
        _logger = logger;
        _loggerFactory = loggerFactory;
        _providerManager = providerManager;
        _serverConfigurationManager = serverConfigurationManager;
        _httpClientFactory = httpClientFactory;
        _quickConnect = quickConnect;
        _logger.LogInformation("SSO Controller initialized");
    }

    /// <summary>
    /// The GET endpoint for OpenID provider to callback to. Returns a webpage that parses client data and completes auth.
    /// </summary>
    /// <param name="provider">The ID of the provider which will use the callback information.</param>
    /// <param name="state">The current request state.</param>
    /// <returns>A webpage that will complete the client-side flow.</returns>
    // Actually a GET: https://github.com/IdentityModel/IdentityModel.OidcClient/issues/325
    [HttpGet("OID/r/{provider}")]
    [HttpGet("OID/redirect/{provider}")]
    public async Task<ActionResult> OidPost(
        [FromRoute] string provider,
        [FromQuery] string state) // Although this is a GET function, this function is called `Post` for consistency with SAML
    {
        OidConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.OidConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            if (string.IsNullOrEmpty(state))
            {
                return BadRequest("Missing state");
            }

            var timedState = StateManager.Get(state, provider);
            if (timedState == null)
            {
                return BadRequest("Invalid or expired state");
            }

            if (!OidBrowserBinding.Verify(Request, state, timedState.BrowserBindingHash))
            {
                // Drop the flow so the authorization code in this URL cannot be replayed from the starting browser.
                StateManager.RemoveUnvalidated(state);
                return BadRequest("This sign-in link was already used or was started in another browser. Start again.");
            }

            var requestBase = GetRequestBase(config.SchemeOverride, config.PortOverride);

            var scopes = config.OidScopes ?? Array.Empty<string>();
            var options = new OidcClientOptions
            {
                Authority = config.OidEndpoint?.Trim(),
                ClientId = config.OidClientId?.Trim(),
                ClientSecret = config.OidSecret?.Trim(),
                // Must match the redirect_uri sent at authorization time, which is the path the IDP called back on.
                RedirectUri = requestBase + $"/sso/OID/{(Request.Path.Value.Contains("/redirect/", StringComparison.InvariantCultureIgnoreCase) ? "redirect" : "r")}/" + provider,
                Scope = string.Join(" ", scopes.Prepend("openid profile")),
                DisablePushedAuthorization = config.DisablePushedAuthorization,
                LoggerFactory = _loggerFactory,
                LoadProfile = !config.DoNotLoadProfile,
                HttpClientFactory = o =>
                {
                    var client = _httpClientFactory.CreateClient();
                    System.Reflection.Assembly assembly = System.Reflection.Assembly.GetExecutingAssembly();
                    System.Diagnostics.FileVersionInfo fvi = System.Diagnostics.FileVersionInfo.GetVersionInfo(assembly.Location);
                    string version = fvi.FileVersion;
                    client.DefaultRequestHeaders.UserAgent.ParseAdd($"Jellyfin-Plugin-SSO-Auth +{version} (https://github.com/danbro96/jellyfin-plugin-sso)");
                    return client;
                }
            };
            var oidEndpointUri = new Uri(config.OidEndpoint?.Trim());
            options.Policy.Discovery.AdditionalEndpointBaseAddresses.Add(oidEndpointUri.GetLeftPart(UriPartial.Authority));
            options.Policy.Discovery.ValidateEndpoints = !config.DoNotValidateEndpoints; // For Google and other providers with different endpoints
            options.Policy.Discovery.RequireHttps = !config.DisableHttps;
            options.Policy.Discovery.ValidateIssuerName = !config.DoNotValidateIssuerName;
            var oidcClient = new OidcClient(options);
            var currentState = timedState.State;
            var result = await oidcClient.ProcessResponseAsync(Request.QueryString.Value, currentState).ConfigureAwait(false);

            if (result.IsError)
            {
                return ReturnError(StatusCodes.Status400BadRequest, $"Error logging in: {result.Error} - {result.ErrorDescription}");
            }

            if (!config.EnableFolderRoles && config.EnabledFolders != null)
            {
                timedState.Folders = new List<string>(config.EnabledFolders);
            }
            else
            {
                timedState.Folders = new List<string>();
            }

            timedState.EnableLiveTv = config.EnableLiveTv;
            timedState.EnableLiveTvManagement = config.EnableLiveTvManagement;

            if (config.AvatarUrlFormat is not null)
            {
                timedState.AvatarURL = result.User.Claims.Aggregate(
                    config.AvatarUrlFormat,
                    (s, claim) => s.Contains($"@{{{claim.Type}}}") ? s.Replace($"@{{{claim.Type}}}", claim.Value) : s);
            }

            // Evaluate the provider's claims against the RBAC configuration. The resolver returns
            // role-derived signals which are merged onto the config-based defaults set above; it
            // never downgrades a permission, so we OR/append rather than assign.
            var authResult = OidcRoleResolver.Resolve(result.User.Claims, config);
            if (authResult.Username is not null)
            {
                timedState.Username = authResult.Username;
            }

            timedState.Valid |= authResult.Valid;
            timedState.Admin |= authResult.Admin;
            timedState.Folders.AddRange(authResult.Folders);
            timedState.EnableLiveTv |= authResult.EnableLiveTv;
            timedState.EnableLiveTvManagement |= authResult.EnableLiveTvManagement;

            bool isLinking = timedState.IsLinking;

            if (timedState.Valid)
            {
                if (timedState.IsQuickConnect)
                {
                    return Redirect(requestBase + "/sso/OID/QuickConnect/" + Uri.EscapeDataString(provider) + "?state=" + Uri.EscapeDataString(state));
                }

                _logger.LogInformation($"Is request linking: {isLinking}");
                return Content(WebResponse.Generator(data: state, provider: provider, baseUrl: requestBase, mode: "OID", isLinking: isLinking), MediaTypeNames.Text.Html);
            }
            else if (string.IsNullOrWhiteSpace(timedState.Username))
            {
                _logger.LogWarning(
                    "OpenID provider {Provider} sent no usable {UsernameClaim} or sub claim: {@Claims}",
                    provider,
                    config.DefaultUsernameClaim?.Trim() ?? "preferred_username",
                    result.User.Claims.Select(o => new { o.Type, o.Value }));

                return ReturnError(StatusCodes.Status401Unauthorized, "Error logging in: the provider did not send a username.");
            }
            else
            {
                _logger.LogWarning(
                    "OpenID user {Username} has one or more incorrect role claims: {@Claims}. Expected any one of: {@ExpectedClaims}",
                    timedState.Username,
                    result.User.Claims.Select(o => new { o.Type, o.Value }),
                    config.Roles);

                return ReturnError(StatusCodes.Status401Unauthorized, "Error. Check permissions.");
            }
        }

        // If the config doesn't have an active provider matching the requeset, show an error
        return BadRequest("No matching provider found");
    }

    /// <summary>
    /// Initiates the login flow for OpenID. This redirects the user to the auth provider.
    /// </summary>
    /// <param name="provider">The name of the provider.</param>
    /// <param name="isLinking">Whether or not this request is to link accounts (Rather than authenticate).</param>
    /// <param name="quickConnect">Whether this request signs in a Quick Connect device rather than this browser.</param>
    /// <returns>An asynchronous result for the authentication.</returns>
    [HttpGet("OID/p/{provider}")]
    [HttpGet("OID/start/{provider}")]
    public async Task<ActionResult> OidChallenge(string provider, [FromQuery] bool isLinking = false, [FromQuery] bool quickConnect = false)
    {
        StateManager.RemoveExpired();
        OidConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.OidConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            if (quickConnect && isLinking)
            {
                return BadRequest("Quick Connect cannot be combined with account linking");
            }

            if (quickConnect && !_quickConnect.IsEnabled)
            {
                return ReturnError(StatusCodes.Status400BadRequest, "Quick Connect is disabled on this server.");
            }

            string redirectUri = GetRequestBase(config.SchemeOverride, config.PortOverride) + OidCallbackPath(provider, Request.Path.Value, isLinking);

            var options = new OidcClientOptions
            {
                Authority = config.OidEndpoint?.Trim(),
                ClientId = config.OidClientId?.Trim(),
                ClientSecret = config.OidSecret?.Trim(),
                RedirectUri = redirectUri,
                Scope = string.Join(" ", (config.OidScopes ?? Array.Empty<string>()).Prepend("openid profile")),
                DisablePushedAuthorization = config.DisablePushedAuthorization,
                LoggerFactory = _loggerFactory,
                LoadProfile = !config.DoNotLoadProfile,
                HttpClientFactory = o =>
                {
                    var client = _httpClientFactory.CreateClient();
                    System.Reflection.Assembly assembly = System.Reflection.Assembly.GetExecutingAssembly();
                    System.Diagnostics.FileVersionInfo fvi = System.Diagnostics.FileVersionInfo.GetVersionInfo(assembly.Location);
                    string version = fvi.FileVersion;

                    client.DefaultRequestHeaders.UserAgent.ParseAdd($"Jellyfin-Plugin-SSO-Auth +{version} (https://github.com/danbro96/jellyfin-plugin-sso)");
                    return client;
                }
            };
            var oidEndpointUri = new Uri(config.OidEndpoint?.Trim());
            options.Policy.Discovery.AdditionalEndpointBaseAddresses.Add(oidEndpointUri.GetLeftPart(UriPartial.Authority));
            options.Policy.Discovery.ValidateEndpoints = !config.DoNotValidateEndpoints; // For Google and other providers with different endpoints
            options.Policy.Discovery.RequireHttps = !config.DisableHttps;
            options.Policy.Discovery.ValidateIssuerName = !config.DoNotValidateIssuerName;
            var oidcClient = new OidcClient(options);
            var state = await oidcClient.PrepareLoginAsync().ConfigureAwait(false);

            if (state.IsError)
            {
                return ReturnError(StatusCodes.Status400BadRequest, $"Error preparing login: {state.Error} - {state.ErrorDescription}");
            }

            var timedState = new TimedAuthorizeState(state, DateTime.UtcNow, provider);

            // Track whether this is a linking request or not.
            timedState.IsLinking = isLinking;
            timedState.IsQuickConnect = quickConnect;
            // Browsers drop a Secure cookie set over http, so follow the scheme of this request, not SchemeOverride.
            timedState.BrowserBindingHash = OidBrowserBinding.Issue(Response, state.State, BindingCookiePath(), Request.IsHttps, StateManager.Lifetime);
            StateManager.Add(timedState);

            // Serve a loading page that redirects to the provider instead of a bare 302, so the
            // user sees a spinner immediately; it persists through the silent redirect chain
            // until the callback page renders.
            return Content(WebResponse.LoadingRedirect(state.StartUrl), MediaTypeNames.Text.Html);
        }

        return BadRequest("No matching provider found");
    }

    /// <summary>
    /// Adds an OpenID auth configuration. Requires administrator privileges. If the provider already exists, it will be removed and readded.
    /// </summary>
    /// <param name="provider">The name of the provider to add.</param>
    /// <param name="config">The OID configuration (deserialized from a JSON post).</param>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpPost("OID/Add/{provider}")]
    public void OidAdd(string provider, [FromBody] OidConfig config)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs[provider] = config;
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    /// <summary>
    /// Deletes an OpenID provider.
    /// </summary>
    /// <param name="provider">Name of provider to delete.</param>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/Del/{provider}")]
    public void OidDel(string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs.Remove(provider);
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    /// <summary>
    /// Lists the OpenID providers configured. Requires administrator privileges.
    /// </summary>
    /// <returns>The list of OpenID configurations.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/Get")]
    public ActionResult OidProviders()
    {
        return Ok(SSOPlugin.Instance.Configuration.OidConfigs);
    }

    /// <summary>
    /// Lists the OpenID providers names only.
    /// </summary>
    /// <returns>The list of OpenID configurations.</returns>
    [HttpGet("OID/GetNames")]
    public ActionResult OidProviderNames()
    {
        return Ok(SSOPlugin.Instance.Configuration.OidConfigs.Keys);
    }

    /// <summary>
    /// Lists the SAML providers names only.
    /// </summary>
    /// <returns>The list of OpenID configurations.</returns>
    [HttpGet("SAML/GetNames")]
    public ActionResult SamlProviderNames()
    {
        return Ok(SSOPlugin.Instance.Configuration.SamlConfigs.Keys);
    }

    /// <summary>
    /// This is a debug endpoint to list all running OpenID flows. Requires administrator privileges.
    /// </summary>
    /// <returns>The list of OpenID flows in progress.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/States")]
    public ActionResult OidStates()
    {
        return Ok(StateManager.List());
    }

    /// <summary>
    /// This endpoint accepts JSON and will authorize the user from the device values passed from the client.
    /// </summary>
    /// <param name="provider">Name of provider to authenticate against.</param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [HttpPost("OID/Auth/{provider}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> OidAuth(string provider, [FromBody] AuthResponse response)
    {
        OidConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.OidConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            var timedState = StateManager.Redeem(response.Data, provider, isLinking: false, Request);
            if (timedState != null)
            {
                OidBrowserBinding.Clear(Response, response.Data, BindingCookiePath(), Request.IsHttps);
                var user = await ProvisionOidUserAsync(provider, config, timedState).ConfigureAwait(false);
                return Ok(await Authenticate(user, response).ConfigureAwait(false));
            }
        }

        return Problem("Something went wrong");
    }

    /// <summary>
    /// Shows the Quick Connect code form for a flow that has been signed in at the provider.
    /// </summary>
    /// <param name="provider">Name of provider the flow belongs to.</param>
    /// <param name="state">The state value of the flow.</param>
    /// <returns>The code form, or a page saying the flow has ended.</returns>
    [HttpGet("OID/QuickConnect/{provider}")]
    public ActionResult OidQuickConnectForm(string provider, [FromQuery] string state)
    {
        var timedState = GetQuickConnectFlow(provider, state, out _);
        if (timedState == null)
        {
            return SecureHtml(WebResponse.QuickConnectExpired());
        }

        return SecureHtml(timedState.QuickConnectCompleted
            ? WebResponse.QuickConnectDone(timedState.Username)
            : WebResponse.QuickConnectForm(state, timedState.Username));
    }

    /// <summary>
    /// Signs in the Quick Connect device showing the given code as the user who completed the flow.
    /// </summary>
    /// <param name="provider">Name of provider the flow belongs to.</param>
    /// <param name="state">The state value of the flow.</param>
    /// <param name="code">The code the device shows.</param>
    /// <returns>A webpage confirming the sign-in, or asking for the code again.</returns>
    [HttpPost("OID/QuickConnect/{provider}")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<ActionResult> OidQuickConnect(string provider, [FromForm] string state, [FromForm] string code)
    {
        var timedState = GetQuickConnectFlow(provider, state, out var config);
        if (timedState == null)
        {
            return SecureHtml(WebResponse.QuickConnectExpired());
        }

        await timedState.QuickConnectGate.WaitAsync(HttpContext.RequestAborted).ConfigureAwait(false);
        try
        {
            return await SubmitQuickConnectCodeAsync(provider, state, code, config, timedState).ConfigureAwait(false);
        }
        finally
        {
            timedState.QuickConnectGate.Release();
        }
    }

    /// <summary>
    /// This is the callback for the SAML flow. This creates a webpage to complete auth.
    /// </summary>
    /// <param name="provider">The provider that is calling back.</param>
    /// <param name="relayState">
    ///    RelayState given in the original saml request. If it is equal to "linking",
    ///    We consider this to be a linking request.
    /// </param>
    /// <returns>A webpage that will complete the client-side flow.</returns>
    [HttpPost("SAML/p/{provider}")]
    [HttpPost("SAML/post/{provider}")]
    public ActionResult SamlPost(string provider, [FromQuery] string relayState = null)
    {
        SamlConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.SamlConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        bool isLinking = relayState == "linking";

        _logger.LogInformation(
            $"SAML request has relayState of {relayState}");

        if (config.Enabled)
        {
            var samlResponse = new Response(config.SamlCertificate, Request.Form["SAMLResponse"]);

            if (!samlResponse.IsValid())
            {
                return Problem("Invalid SAML signature");
            }

            bool valid = false;

            string[] configuredRoles = config.Roles ?? Array.Empty<string>();

            // If no roles are configured, don't use RBAC
            if (configuredRoles.Length == 0)
            {
                valid = true;
            }

            // Check if user is allowed to log in based on roles
            foreach (string role in samlResponse.GetCustomAttributes("Role"))
            {
                foreach (string allowedRole in configuredRoles)
                {
                    if (allowedRole.Equals(role))
                    {
                        valid = true;
                    }
                }
            }

            if (valid)
            {
                return Content(
                        WebResponse.Generator(
                            data: Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(samlResponse.Xml)),
                            provider: provider,
                            baseUrl: GetRequestBase(config.SchemeOverride, config.PortOverride),
                            mode: "SAML",
                            isLinking: isLinking),
                        MediaTypeNames.Text.Html);
            }

            _logger.LogWarning(
                "SAML user: {UserId} has insufficient roles: {@Roles}. Expected any one of: {@ExpectedRoles}",
                samlResponse.GetNameID(),
                samlResponse.GetCustomAttributes("Role"),
                config.Roles);
            return ReturnError(StatusCodes.Status401Unauthorized, "Error. Check permissions.");
        }

        return ReturnError(StatusCodes.Status400BadRequest, "No active providers found");
    }

    /// <summary>
    /// Initializes the SAML flow. This will redirect the user to the SAML provider.
    /// </summary>
    /// <param name="provider">The provider to being the flow with.</param>
    /// <param name="isLinking">Whether this flow intends to link an account, or initiate auth.</param>
    /// <returns>A redirect to the SAML provider's auth page.</returns>
    [HttpGet("SAML/p/{provider}")]
    [HttpGet("SAML/start/{provider}")]
    public ActionResult SamlChallenge(string provider, [FromQuery] bool isLinking = false)
    {
        SamlConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.SamlConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            string redirectUri = GetRequestBase(config.SchemeOverride, config.PortOverride) + SamlCallbackPath(provider, Request.Path.Value, isLinking);
            string relayState = null;
            if (isLinking)
            {
                relayState = "linking";
            }

            var request = new AuthRequest(
                config.SamlClientId.Trim(),
                redirectUri);

            return Redirect(request.GetRedirectUrl(config.SamlEndpoint.Trim(), relayState));
        }

        return BadRequest("No matching provider found");
    }

    /// <summary>
    /// Adds a SAML configuration. If the provider already exists, overwrite it.
    /// </summary>
    /// <param name="provider">The provider name to add.</param>
    /// <param name="newConfig">The SAML configuration object (deserialized) from JSON.</param>
    /// <returns>The success result.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpPost("SAML/Add/{provider}")]
    public OkResult SamlAdd(string provider, [FromBody] SamlConfig newConfig)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.SamlConfigs[provider] = newConfig;
        SSOPlugin.Instance.UpdateConfiguration(configuration);
        return Ok();
    }

    /// <summary>
    /// Deletes a provider from the configuration with a given ID.
    /// </summary>
    /// <param name="provider">The ID of the provider to delete.</param>
    /// <returns>The success result.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("SAML/Del/{provider}")]
    public OkResult SamlDel(string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.SamlConfigs.Remove(provider);
        SSOPlugin.Instance.UpdateConfiguration(configuration);
        return Ok();
    }

    /// <summary>
    /// Returns a list of all SAML providers configured. Requires administrator privileges.
    /// </summary>
    /// <returns>A list of all of the Saml providers available.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("SAML/Get")]
    public ActionResult SamlProviders()
    {
        return Ok(SSOPlugin.Instance.Configuration.SamlConfigs);
    }

    /// <summary>
    /// This endpoint accepts JSON and will authorize the user from the device values passed from the client.
    /// </summary>
    /// <param name="provider">The provider to authenticate against.</param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [HttpPost("SAML/Auth/{provider}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> SamlAuth(string provider, [FromBody] AuthResponse response)
    {
        SamlConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.SamlConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            bool isAdmin = false;
            bool liveTv = config.EnableLiveTv;
            bool liveTvManagement = config.EnableLiveTvManagement;
            var samlResponse = new Response(config.SamlCertificate, response.Data);

            if (!samlResponse.IsValid())
            {
                return Problem("Invalid SAML signature");
            }

            List<string> folders;
            if (!config.EnableFolderRoles && config.EnabledFolders != null)
            {
                folders = new List<string>(config.EnabledFolders);
            }
            else
            {
                folders = new List<string>();
            }

            foreach (string role in samlResponse.GetCustomAttributes("Role"))
            {
                if (config.AdminRoles != null)
                {
                    foreach (string allowedRole in config.AdminRoles)
                    {
                        if (allowedRole.Equals(role))
                        {
                            isAdmin = true;
                        }
                    }
                }

                if (config.EnableFolderRoles)
                {
                    if (config.FolderRoleMapping != null)
                    {
                        foreach (FolderRoleMap folderRoleMap in config.FolderRoleMapping)
                        {
                            if (folderRoleMap.Role.Equals(role))
                            {
                                folders.AddRange(folderRoleMap.Folders);
                            }
                        }
                    }
                }

                if (config.EnableLiveTvRoles)
                {
                    if (config.LiveTvRoles != null)
                    {
                        foreach (string allowedLiveTvRole in config.LiveTvRoles)
                        {
                            if (allowedLiveTvRole.Equals(role))
                            {
                                liveTv = true;
                            }
                        }
                    }

                    if (config.LiveTvManagementRoles != null)
                    {
                        foreach (string allowedLiveTvManagementRole in config.LiveTvManagementRoles)
                        {
                            if (allowedLiveTvManagementRole.Equals(role))
                            {
                                liveTvManagement = true;
                            }
                        }
                    }
                }
            }

            Guid userId = await CreateCanonicalLinkAndUserIfNotExist("saml", provider, samlResponse.GetNameID());

            var user = await ApplyUserPolicyAsync(
                userId,
                isAdmin,
                config.EnableAuthorization,
                config.EnableAllFolders,
                folders.ToArray(),
                liveTv,
                liveTvManagement,
                config.DefaultProvider?.Trim(),
                null)
                .ConfigureAwait(false);
            return Ok(await Authenticate(user, response).ConfigureAwait(false));
        }

        return Problem("Something went wrong");
    }

    /// <summary>
    /// Removes a user from SSO auth and switches it back to another auth provider. Requires administrator privileges.
    /// </summary>
    /// <param name="username">The username to switch to the new provider.</param>
    /// <param name="provider">The new provider to switch to.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpPost("Unregister/{username}")]
    public async Task<ActionResult> Unregister(string username, [FromBody] string provider)
    {
        User user = _userManager.GetUserByName(username);
        if (user == null)
        {
            return NotFound("No matching user found");
        }

        user.AuthenticationProviderId = provider;
        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);

        return Ok();
    }

    private SerializableDictionary<string, Guid> GetCanonicalLinks(string mode, string provider)
    {
        SerializableDictionary<string, Guid> links = null;

        switch (mode.ToLower())
        {
            case "saml":
                links = SSOPlugin.Instance.Configuration.SamlConfigs[provider].CanonicalLinks;
                break;
            case "oid":
                links = SSOPlugin.Instance.Configuration.OidConfigs[provider].CanonicalLinks;
                break;
            default:
                throw new ArgumentException($"{mode} is not a valid choice between 'saml' and 'oid'");
        }

        if (links == null)
        {
            links = new SerializableDictionary<string, Guid>();
        }

        return links;
    }

    private async Task<Guid> CreateCanonicalLinkAndUserIfNotExist(string mode, string provider, string canonicalName)
    {
        User user = null;

        // First try to get the user by its id in case it was already registered before
        Guid userId = Guid.Empty;
        try
        {
            userId = GetCanonicalLink(mode, provider, canonicalName);
        }
        catch (KeyNotFoundException)
        {
            userId = Guid.Empty;
        }

        // No userId found? Let's try and find the user by name instead
        if (userId == Guid.Empty)
        {
            user = _userManager.GetUserByName(canonicalName);
        }
        else
        {
            user = _userManager.GetUserById(userId);
        }

        if (user == null)
        {
            _logger.LogInformation($"SSO user {canonicalName} doesn't exist, creating...");
            user = await _userManager.CreateUserAsync(canonicalName).ConfigureAwait(false);
            user.AuthenticationProviderId = GetType().FullName;
            // https://jonathancrozier.com/blog/how-to-generate-a-cryptographically-secure-random-string-in-dot-net-with-c-sharp
            user.Password = _cryptoProvider.CreatePasswordHash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))).ToString();

            // Make sure there aren't any trailing existing links
            var links = GetCanonicalLinks(mode, provider);
            links.Remove(canonicalName);
            UpdateCanonicalLinkConfig(links, mode, provider);
        }

        userId = Guid.Empty;
        try
        {
            userId = GetCanonicalLink(mode, provider, canonicalName);
        }
        catch (KeyNotFoundException)
        {
            userId = Guid.Empty;
        }

        if (userId == Guid.Empty)
        {
            _logger.LogInformation("SSO user link doesn't exist, creating...");
            userId = user.Id;
            CreateCanonicalLink(mode, provider, userId, canonicalName);
        }

        return userId;
    }

    private Guid GetCanonicalLink(string mode, string provider, string canonicalName)
    {
        SerializableDictionary<string, Guid> links = null;
        Guid userId = Guid.Empty;

        links = GetCanonicalLinks(mode, provider);

        userId = links[canonicalName];

        return userId;
    }

    /// <summary>
    /// Create a canonical link for a given user. Must be performed by the user being changed, or admin.
    /// </summary>
    /// <param name="mode">The mode of the function; SAML or OID.</param>
    /// <param name="provider">The name of the provider to link to a jellyfin account.</param>
    /// <param name="jellyfinUserId">The user ID within jellyfin to link to the provider.</param>
    /// <param name="authResponse">The client information to authenticate the user with.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize]
    [HttpPost("{mode}/Link/{provider}/{jellyfinUserId}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> AddCanonicalLink([FromRoute] string mode, [FromRoute] string provider, [FromRoute] Guid jellyfinUserId, [FromBody] AuthResponse authResponse)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "User is not allowed to link SSO providers.");
        }

        switch (mode.ToLower())
        {
            case "saml":
                return SamlLink(provider, jellyfinUserId, authResponse);
            case "oid":
                return OidLink(provider, jellyfinUserId, authResponse);
            default:
                throw new ArgumentException($"{mode} is not a valid choice between 'saml' and 'oid'");
        }
    }

    /// <summary>
    /// Unregisters a given mapping from id within provider to user.
    /// </summary>
    /// <param name="mode">The mode of the function; SAML or OID.</param>
    /// <param name="provider">The name of the provider from which the link should be removed.</param>
    /// <param name="jellyfinUserId">The user ID within jellyfin to unlink from the provider.</param>
    /// <param name="canonicalName">The user ID within jellyfin to unlink.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize]
    [HttpDelete("{mode}/Link/{provider}/{jellyfinUserId}/{canonicalName}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> DeleteCanonicalLink([FromRoute] string mode, [FromRoute] string provider, [FromRoute] Guid jellyfinUserId, [FromRoute] string canonicalName)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "Current user is not allowed to unlink SSO providers for user ID.");
        }

        Guid linkedId = GetCanonicalLink(mode, provider, canonicalName);

        if (linkedId != jellyfinUserId)
        {
            return StatusCode(StatusCodes.Status409Conflict, "jellyfin UID does not match id registered to that canonical name.");
        }

        var links = GetCanonicalLinks(mode, provider);

        links.Remove(canonicalName);

        return UpdateCanonicalLinkConfig(links, mode, provider);
    }

    /// <summary>
    /// Gets all the saml links for a user.
    /// </summary>
    /// <param name="jellyfinUserId">The user ID within jellyfin for which to return the links.</param>
    /// <returns>A dictionary of provider : link mappings.</returns>
    [Authorize]
    [HttpGet("saml/links/{jellyfinUserId}")]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult<SerializableDictionary<string, IEnumerable<string>>>> GetSamlLinksByUser(Guid jellyfinUserId)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "Non-admin is not allowed to query other user's mappings.");
        }

        var mappings = new SerializableDictionary<string, IEnumerable<string>>();
        var providerList = SSOPlugin.Instance.Configuration.SamlConfigs;

        foreach (var providerName in providerList.Keys)
        {
            var canonLinks = providerList[providerName].CanonicalLinks;
            var canonKeys = from link in canonLinks where link.Value == jellyfinUserId select link.Key;
            mappings[providerName] = canonKeys;
        }

        return mappings;
    }

    /// <summary>
    /// Gets all the oid links for a user.
    /// </summary>
    /// <param name="jellyfinUserId">The user ID within jellyfin for which to return the links.</param>
    /// <returns>A dictionary of provider : link mappings.</returns>
    [Authorize]
    [HttpGet("oid/links/{jellyfinUserId}")]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult<SerializableDictionary<string, IEnumerable<string>>>> GetOidLinksByUser(Guid jellyfinUserId)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "Non-admin is not allowed to query other user's mappings.");
        }

        var mappings = new SerializableDictionary<string, IEnumerable<string>>();
        var providerList = SSOPlugin.Instance.Configuration.OidConfigs;

        foreach (var providerName in providerList.Keys)
        {
            var canonLinks = providerList[providerName].CanonicalLinks;
            var canonKeys = from link in canonLinks where link.Value == jellyfinUserId select link.Key;
            mappings[providerName] = canonKeys;
        }

        return mappings;
    }

    /// <summary>
    /// Validate a saml link request and create the link if it is valid.
    /// </summary>
    /// <param name="provider">The provider to authenticate against.</param>
    /// <param name="jellyfinUserId">
    ///   The ID of the account to be linked to the provider.
    ///   Must be performed by this user, or an admin.
    /// </param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    private ActionResult SamlLink(string provider, Guid jellyfinUserId, AuthResponse response)
    {
        SamlConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.SamlConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        var samlResponse = new Response(config.SamlCertificate, response.Data);

        if (!samlResponse.IsValid())
        {
            return Problem("Invalid SAML signature");
        }

        string providerUserId = samlResponse.GetNameID();

        return CreateCanonicalLink("saml", provider, jellyfinUserId, providerUserId);
    }

    /// <summary>
    /// Validate an OIDC link request and create the link if it is valid.
    /// </summary>
    /// <param name="provider">The provider to authenticate against.</param>
    /// <param name="jellyfinUserId">
    ///   The ID of the account to be linked to the provider.
    ///   Must be performed by this user, or an admin.
    /// </param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    private ActionResult OidLink(string provider, Guid jellyfinUserId, AuthResponse response)
    {
        OidConfig config;
        try
        {
            config = SSOPlugin.Instance.Configuration.OidConfigs[provider];
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        var timedState = StateManager.Redeem(response.Data, provider, isLinking: true, Request);
        if (timedState != null)
        {
            OidBrowserBinding.Clear(Response, response.Data, BindingCookiePath(), Request.IsHttps);
            return CreateCanonicalLink("oid", provider, jellyfinUserId, timedState.Username);
        }

        return Problem("Something went wrong!");
    }

    private ActionResult CreateCanonicalLink(string mode, string provider, [FromRoute] Guid jellyfinUserId, string providerUserId)
    {
        SerializableDictionary<string, Guid> links = null;
        try
        {
            links = GetCanonicalLinks(mode, provider);
        }
        catch (KeyNotFoundException)
        {
            return BadRequest("No matching provider found");
        }

        links[providerUserId] = jellyfinUserId;
        UpdateCanonicalLinkConfig(links, mode, provider);

        return NoContent();
    }

    private OkResult UpdateCanonicalLinkConfig(SerializableDictionary<string, Guid> links, string mode, string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        switch (mode.ToLower())
        {
            case "saml":
                configuration.SamlConfigs[provider].CanonicalLinks = links;
                break;
            case "oid":
                configuration.OidConfigs[provider].CanonicalLinks = links;
                break;
            default:
                throw new ArgumentException($"{mode} is not a valid choice between 'saml' and 'oid'");
        }

        SSOPlugin.Instance.UpdateConfiguration(configuration);
        return Ok();
    }

    /// <summary>
    /// Authenticates the user with the given information.
    /// </summary>
    /// <param name="user">The user to authenticate.</param>
    /// <param name="authResponse">The client information to authenticate the user with.</param>
    private async Task<AuthenticationResult> Authenticate(User user, AuthResponse authResponse)
    {
        var authRequest = new AuthenticationRequest();
        authRequest.UserId = user.Id;
        authRequest.Username = user.Username;
        authRequest.App = authResponse.AppName;
        authRequest.AppVersion = authResponse.AppVersion;
        authRequest.DeviceId = authResponse.DeviceID;
        authRequest.DeviceName = authResponse.DeviceName;
        _logger.LogInformation("Auth request created...");

        return await _sessionManager.AuthenticateDirect(authRequest).ConfigureAwait(false);
    }

    private async Task<User> ProvisionOidUserAsync(string provider, OidConfig config, TimedAuthorizeState state)
    {
        Guid userId = await CreateCanonicalLinkAndUserIfNotExist("oid", provider, state.Username);
        return await ApplyUserPolicyAsync(
            userId,
            state.Admin,
            config.EnableAuthorization,
            config.EnableAllFolders,
            state.Folders.ToArray(),
            state.EnableLiveTv,
            state.EnableLiveTvManagement,
            config.DefaultProvider?.Trim(),
            state.AvatarURL).ConfigureAwait(false);
    }

    /// <summary>
    /// Applies the provider's permissions, avatar and default login provider to a user.
    /// </summary>
    /// <param name="userId">The user id of the user to update.</param>
    /// <param name="isAdmin">Determines whether this user is an administrator.</param>
    /// <param name="enableAuthorization">Determines whether RBAC is used for this user.</param>
    /// <param name="enableAllFolders">Determines whether all folders are enabled.</param>
    /// <param name="enabledFolders">Determines which folders should be enabled for this client.</param>
    /// <param name="enableLiveTv">Determines whether live TV access is allowed for this user.</param>
    /// <param name="enableLiveTvAdmin">Determines whether live TV can be managed by this user.</param>
    /// <param name="defaultProvider">The default provider of the user to be set after logging in.</param>
    /// <param name="avatarUrl">The new avatar url for the user.</param>
    /// <returns>The updated user.</returns>
    private async Task<User> ApplyUserPolicyAsync(Guid userId, bool isAdmin, bool enableAuthorization, bool enableAllFolders, string[] enabledFolders, bool enableLiveTv, bool enableLiveTvAdmin, string defaultProvider, string avatarUrl)
    {
        User user = _userManager.GetUserById(userId);
        if (enableAuthorization)
        {
            user.SetPermission(PermissionKind.IsAdministrator, isAdmin);
            user.SetPermission(PermissionKind.EnableAllFolders, enableAllFolders);
            if (!enableAllFolders)
            {
                user.SetPreference(PreferenceKind.EnabledFolders, enabledFolders);
            }
        }

        if (avatarUrl is not null)
        {
            try
            {
                using var client = _httpClientFactory.CreateClient();

                System.Reflection.Assembly assembly = System.Reflection.Assembly.GetExecutingAssembly();
                System.Diagnostics.FileVersionInfo fvi = System.Diagnostics.FileVersionInfo.GetVersionInfo(assembly.Location);
                string version = fvi.FileVersion;
                client.DefaultRequestHeaders.UserAgent.ParseAdd($"Jellyfin-Plugin-SSO-Auth +{version} (https://github.com/danbro96/jellyfin-plugin-sso)");

                var avatarResponse = await client.GetAsync(avatarUrl);

                if (!avatarResponse.Content.Headers.TryGetValues("content-type", out var contentTypeList))
                {
                    throw new Exception("Cannot get Content-Type of image : " + avatarUrl);
                }

                var contentType = contentTypeList.First();
                if (!contentType.StartsWith("image"))
                {
                    throw new Exception("Content type of avatar URL is not an image, got :  " + contentType);
                }

                var stream = await avatarResponse.Content.ReadAsStreamAsync();

                if (user != null)
                {
                    var userDataPath =
                        Path.Combine(
                            _serverConfigurationManager.ApplicationPaths.UserConfigurationDirectoryPath,
                            user.Username);
                    if (user.ProfileImage is not null)
                    {
                        await _userManager.ClearProfileImageAsync(user).ConfigureAwait(false);
                    }

                    user.ProfileImage = new ImageInfo(Path.Combine(userDataPath, ProfileImageFileName(contentType)));

                    await _providerManager.SaveImage(stream, contentType, user.ProfileImage.Path)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception e)
            {
                _logger.LogError(e.Message);
            }
        }

        user.SetPermission(PermissionKind.EnableLiveTvAccess, enableLiveTv);
        user.SetPermission(PermissionKind.EnableLiveTvManagement, enableLiveTvAdmin);
        if (!string.IsNullOrEmpty(defaultProvider))
        {
            user.AuthenticationProviderId = defaultProvider;
            _logger.LogInformation("Set default login provider to " + defaultProvider);
        }

        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
        return user;
    }

    /// <summary>
    /// Gets the file name for a user's profile image downloaded with the given content type.
    /// </summary>
    /// <param name="contentType">The Content-Type of the downloaded image.</param>
    /// <returns>The file name, with the extension for the image type.</returns>
    internal static string ProfileImageFileName(string contentType)
    {
        var mediaType = contentType.Split(';')[0].Trim();
        return "profile" + (MediaBrowser.Model.Net.MimeTypes.ToExtension(mediaType) ?? "." + mediaType.Split('/').Last());
    }

    /// <summary>
    /// Gets the OpenID callback path sent to the provider.
    /// </summary>
    /// <param name="provider">The provider name.</param>
    /// <param name="requestPath">The challenge request path.</param>
    /// <param name="isLinking">Whether the challenge links an account.</param>
    /// <returns>The callback path.</returns>
    internal static string OidCallbackPath(string provider, string requestPath, bool isLinking)
    {
        return $"/sso/OID/{(UsesDescriptiveCallbackPath(requestPath, isLinking) ? "redirect" : "r")}/{provider}";
    }

    /// <summary>
    /// Gets the SAML callback path sent to the provider.
    /// </summary>
    /// <param name="provider">The provider name.</param>
    /// <param name="requestPath">The challenge request path.</param>
    /// <param name="isLinking">Whether the challenge links an account.</param>
    /// <returns>The callback path.</returns>
    internal static string SamlCallbackPath(string provider, string requestPath, bool isLinking)
    {
        return $"/sso/SAML/{(UsesDescriptiveCallbackPath(requestPath, isLinking) ? "post" : "p")}/{provider}";
    }

    // Linking always uses redirect/post; login on /p/ keeps r/p, which older provider registrations allow.
    private static bool UsesDescriptiveCallbackPath(string requestPath, bool isLinking)
    {
        return isLinking || requestPath.Contains("/start/", StringComparison.InvariantCultureIgnoreCase);
    }

    /// <summary>
    /// Gets the scheme of the URL users reach Jellyfin on.
    /// </summary>
    /// <param name="schemeOverride">The provider's scheme override.</param>
    /// <param name="requestScheme">The scheme of the request Jellyfin received.</param>
    /// <returns>The override when it is http or https, otherwise the request scheme.</returns>
    internal static string PublicScheme(string schemeOverride, string requestScheme)
    {
        return schemeOverride is "http" or "https" ? schemeOverride : requestScheme;
    }

    private string GetRequestBase(string schemeOverride = null, int? portOverride = null)
    {
        int requestPort;

        if (portOverride != null)
        {
            requestPort = portOverride.Value;
        }
        else
        {
            requestPort = Request.Host.Port ?? -1;
        }

        if ((requestPort == 80 && string.Equals(Request.Scheme, "http", StringComparison.OrdinalIgnoreCase)) || (requestPort == 443 && string.Equals(Request.Scheme, "https", StringComparison.OrdinalIgnoreCase)))
        {
            requestPort = -1;
        }

        return new UriBuilder
        {
            Scheme = PublicScheme(schemeOverride, Request.Scheme),
            Host = Request.Host.Host,
            Port = requestPort,
            Path = Request.PathBase
        }.ToString().TrimEnd('/');
    }

    private TimedAuthorizeState GetQuickConnectFlow(string provider, string state, out OidConfig config)
    {
        if (!SSOPlugin.Instance.Configuration.OidConfigs.TryGetValue(provider, out config) || !config.Enabled)
        {
            return null;
        }

        var timedState = StateManager.GetQuickConnect(state, provider);
        return timedState != null && OidBrowserBinding.Verify(Request, state, timedState.BrowserBindingHash) ? timedState : null;
    }

    private async Task<ActionResult> SubmitQuickConnectCodeAsync(string provider, string state, string code, OidConfig config, TimedAuthorizeState timedState)
    {
        if (timedState.QuickConnectCompleted)
        {
            return SecureHtml(WebResponse.QuickConnectDone(timedState.Username));
        }

        // A concurrent submission may have used up the last attempt while this one waited.
        if (StateManager.GetQuickConnect(state, provider) == null)
        {
            return EndFlow(WebResponse.QuickConnectFailed("This sign-in has expired or had too many wrong codes."));
        }

        // Malformed input never reaches Jellyfin, so it does not use up an attempt.
        var normalizedCode = string.Concat((code ?? string.Empty).Where(c => !char.IsWhiteSpace(c)));
        if (normalizedCode.Length == 0 || !normalizedCode.All(char.IsAsciiDigit))
        {
            return SecureHtml(WebResponse.QuickConnectForm(state, timedState.Username, "Enter the digits shown on your TV."));
        }

        if (timedState.QuickConnectUserId == null)
        {
            try
            {
                timedState.QuickConnectUserId = (await ProvisionOidUserAsync(provider, config, timedState).ConfigureAwait(false)).Id;
            }
            catch (Exception e)
            {
                _logger.LogError(e, "Could not set up {Username} for a Quick Connect sign-in through OpenID provider {Provider}", timedState.Username, provider);
                return EndFlow(WebResponse.QuickConnectFailed("Jellyfin could not set up the account for " + timedState.Username + "."));
            }
        }

        bool authorized;
        try
        {
            authorized = await _quickConnect.AuthorizeRequest(timedState.QuickConnectUserId.Value, normalizedCode).ConfigureAwait(false);
        }
        catch (ResourceNotFoundException e)
        {
            _logger.LogInformation("Quick Connect code rejected: {Reason}", e.Message);
            authorized = false;
        }
        catch (InvalidOperationException e)
        {
            // Jellyfin throws this for an already authorized code, which a retry cannot fix; anything else is a server fault.
            _logger.LogWarning(e, "Quick Connect code could not be authorized for {Username}", timedState.Username);
            return EndFlow(WebResponse.QuickConnectFailed("That code can't be used."));
        }
        catch (AuthenticationException) when (!_quickConnect.IsEnabled)
        {
            return EndFlow(WebResponse.QuickConnectFailed("Quick Connect is disabled on this server."));
        }
        catch (AuthenticationException e)
        {
            _logger.LogWarning("Quick Connect sign-in failed for {Username}: {Reason}", timedState.Username, e.Message);
            return EndFlow(WebResponse.QuickConnectFailed("Jellyfin could not sign in this account."));
        }
        catch (Exception e) when (e is SecurityException or System.Security.SecurityException)
        {
            _logger.LogWarning("Quick Connect sign-in refused for {Username}: {Reason}", timedState.Username, e.Message);
            return EndFlow(WebResponse.QuickConnectFailed("Jellyfin refused to sign in another device for this account (session limit or device restriction)."));
        }

        if (!authorized)
        {
            return RejectCode("That code was not accepted. Check the code on your TV and try again.");
        }

        timedState.QuickConnectCompleted = true;
        _logger.LogInformation("Quick Connect device signed in as {Username} through OpenID provider {Provider}", timedState.Username, provider);
        return SecureHtml(WebResponse.QuickConnectDone(timedState.Username));

        ActionResult RejectCode(string error) => StateManager.RecordQuickConnectFailure(state)
            ? SecureHtml(WebResponse.QuickConnectForm(state, timedState.Username, error))
            : EndFlow(WebResponse.QuickConnectFailed("Too many wrong codes."));

        ActionResult EndFlow(string html)
        {
            OidBrowserBinding.Clear(Response, state, BindingCookiePath(), Request.IsHttps);
            return SecureHtml(html);
        }
    }

    private ContentResult SecureHtml(string html)
    {
        Response.Headers.XFrameOptions = "DENY";
        Response.Headers.ContentSecurityPolicy = "frame-ancestors 'none'";
        Response.Headers.CacheControl = "no-store";
        return Content(html, MediaTypeNames.Text.Html);
    }

    private string BindingCookiePath()
    {
        return Request.PathBase.Add(new PathString("/sso/OID")).Value;
    }

    private ContentResult ReturnError(int code, string message)
    {
        var errorResult = new ContentResult();
        errorResult.Content = message;
        errorResult.ContentType = MediaTypeNames.Text.Plain;
        errorResult.StatusCode = code;
        return errorResult;
    }
}

/// <summary>
/// The data the client should pass back to the API.
/// </summary>
public class AuthResponse
{
    /// <summary>
    /// Gets or sets the device ID of the client.
    /// </summary>
    public string DeviceID { get; set; }

    /// <summary>
    /// Gets or sets the device name of the client.
    /// </summary>
    public string DeviceName { get; set; }

    /// <summary>
    /// Gets or sets the app name of the client.
    /// </summary>
    public string AppName { get; set; }

    /// <summary>
    /// Gets or sets the app version of the client.
    /// </summary>
    public string AppVersion { get; set; }

    /// <summary>
    /// Gets or sets the auth data of the client (for authorizing the response).
    /// </summary>
    public string Data { get; set; }
}

/// <summary>
/// A manager for OpenID to manage the state of the clients.
/// </summary>
public class TimedAuthorizeState
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TimedAuthorizeState"/> class.
    /// </summary>
    /// <param name="state">The AuthorizeState to time.</param>
    /// <param name="created">When this state was created.</param>
    /// <param name="provider">The provider that issued this state.</param>
    public TimedAuthorizeState(AuthorizeState state, DateTime created, string provider)
    {
        State = state;
        Created = created;
        Provider = provider;
        Valid = false;
        Admin = false;
        IsLinking = false;
        EnableLiveTv = false;
        EnableLiveTvManagement = false;
        AvatarURL = null;
    }

    /// <summary>
    /// Gets or sets the Authorization State of the client.
    /// </summary>
    public AuthorizeState State { get; set; }

    /// <summary>
    /// Gets or sets when this object was created to time it out.
    /// </summary>
    public DateTime Created { get; set; }

    /// <summary>
    /// Gets or sets the provider that issued this state. States must only be redeemed at their issuing provider.
    /// </summary>
    public string Provider { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is valid.
    /// </summary>
    public bool Valid { get; set; }

    /// <summary>
    /// Gets or sets the user tied to the state.
    /// </summary>
    public string Username { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is an administrator.
    /// </summary>
    public bool Admin { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the state is
    /// tied to a linking flow (instead of a login flow).
    /// </summary>
    public bool IsLinking { get; set; }

    /// <summary>
    /// Gets or sets the folders the user is allowed access to.
    /// </summary>
    public List<string> Folders { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is allowed to view live TV.
    /// </summary>
    public bool EnableLiveTv { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is allowed to manage live TV.
    /// </summary>
    public bool EnableLiveTvManagement { get; set; }

    /// <summary>
    /// Gets or sets the user avatar url.
    /// </summary>
    public string AvatarURL { get; set; }

    /// <summary>
    /// Gets or sets the hash of the cookie binding this flow to the browser that started it.
    /// </summary>
    public string BrowserBindingHash { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the flow signs in a Quick Connect device rather than this browser.
    /// </summary>
    public bool IsQuickConnect { get; set; }

    /// <summary>
    /// Gets or sets the user provisioned by the first Quick Connect code submission, so retries skip it.
    /// </summary>
    public Guid? QuickConnectUserId { get; set; }

    /// <summary>
    /// Gets or sets how many Quick Connect codes were rejected for this flow.
    /// </summary>
    public int QuickConnectFailures { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether this flow has signed in its Quick Connect device.
    /// </summary>
    public bool QuickConnectCompleted { get; set; }

    /// <summary>
    /// Gets the gate that lets one Quick Connect code submission run at a time for this flow.
    /// </summary>
    public SemaphoreSlim QuickConnectGate { get; } = new SemaphoreSlim(1, 1);
}
