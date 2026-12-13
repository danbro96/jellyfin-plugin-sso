<h1 align="center">Jellyfin SSO Plugin</h1>

<p align="center">

<img alt="Logo" src="https://raw.githubusercontent.com/danbro96/jellyfin-plugin-sso/main/img/logo.png"/>
<br/>
<br/>
<a href="https://github.com/danbro96/jellyfin-plugin-sso">
<img alt="GPL 3.0 License" src="https://img.shields.io/github/license/danbro96/jellyfin-plugin-sso.svg"/>
</a>
<a href="https://github.com/danbro96/jellyfin-plugin-sso/actions/workflows/dotnet.yml">
<img alt="GitHub Actions Build Status" src="https://github.com/danbro96/jellyfin-plugin-sso/actions/workflows/dotnet.yml/badge.svg"/>
</a>
<a href="https://github.com/danbro96/jellyfin-plugin-sso/releases">
<img alt="Current Release" src="https://img.shields.io/github/release/danbro96/jellyfin-plugin-sso.svg"/>
</a>
<a href="https://github.com/danbro96/jellyfin-plugin-sso/releases.atom">
<img alt="Release RSS Feed" src="https://img.shields.io/badge/rss-releases-ffa500?logo=rss" />
</a>
<a href="https://github.com/danbro96/jellyfin-plugin-sso/commits/main.atom">
<img alt="Main Commits RSS Feed" src="https://img.shields.io/badge/rss-commits-ffa500?logo=rss" />
</a>
</p>

> **Fork notice.** This is a community fork of the archived [`9p4/jellyfin-plugin-sso`](https://github.com/9p4/jellyfin-plugin-sso), maintained by [@danbro96](https://github.com/danbro96). It targets Jellyfin 12 / .NET 10, fixes the **native Jellyfin app (Android) login hang** (the device id is resolved via the `NativeShell` bridge, credentials are written without the hidden-iframe busy-wait, and callback errors are surfaced instead of hanging), hardens OpenID login state handling, and signs in TVs and other [Quick Connect clients](#android-tv-and-other-quick-connect-clients) from the OpenID flow. See [Releases](https://github.com/danbro96/jellyfin-plugin-sso/releases) for the changelog. Full credit for the plugin goes to the original authors.

This plugin allows users to sign in through an SSO provider (such as Google, Microsoft, or your own provider). This enables one-click sign-in.

https://user-images.githubusercontent.com/17993169/149681516-f93b43f5-fa5c-4c1f-a909-e5414878a864.mp4

Existing users may link new SSO accounts, or remove existing links using self-service at `/SSOViews/linking`.

## Current State

PRs are welcome to improve the code.

Configure providers on the plugin's settings page in the Jellyfin dashboard (Dashboard → Plugins), or through the [API](#api-endpoints).

**The 5.x release line targets Jellyfin 12. For Jellyfin 10.11 use the 4.x releases; [for older servers (>=10.8)](https://github.com/9p4/jellyfin-plugin-sso/issues/3) use earlier releases.**

Sign-in runs in the web UI, which includes the Android app. Native apps such as Android TV sign in with [Quick Connect from the OpenID flow](#android-tv-and-other-quick-connect-clients).

**This README reflects the branch it is currently on! Switch tags to view version-specific documentation!**

## Providers

[Find provider-specific documentation in providers.md](providers.md).

This fork is tested with **authentik**. Upstream reported the following as working; they are not tested in this fork:

- Authelia
- Keycloak (OIDC & SAML)
- Pocket ID
- Kanidm
- Google OpenID: works, but usernames are all numeric

## Supported Protocols

- [OpenID](https://openid.net/developers/how-connect-works/)
- [SAML](https://www.cloudflare.com/learning/access-management/what-is-saml/)

## Security

All information passed from the client is validated with either a certificate or a secret internal state. Report suspected vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Installing

Add the package repo [https://raw.githubusercontent.com/danbro96/jellyfin-plugin-sso/manifest-release/manifest.json](https://raw.githubusercontent.com/danbro96/jellyfin-plugin-sso/manifest-release/manifest.json) to your Jellyfin plugin repositories.

Then, install the plugin from the plugin catalog!

If you are migrating from upstream, remove the old `9p4` repository first. The fork uses the same plugin GUID, so it installs in place and your provider configuration is preserved.

See [Contributing](#contributing) for instructions on how to build from source.

## Examples

### Login page buttons

Both fields are under Dashboard → Branding. The "Login disclaimer" is rendered as Markdown, so keep the HTML free of blank lines, and use forms rather than links: Jellyfin opens links in the disclaimer in a new tab. Replace `PROVIDER_NAME` with your provider's name. If Jellyfin runs under a base URL, prefix the paths with it.

To add an SSO button under Jellyfin's own login form, put this in "Login disclaimer":

```html
<form action="/sso/OID/start/PROVIDER_NAME" method="get">
  <button type="submit" class="raised block emby-button button-submit">
    Sign in with SSO
  </button>
</form>
```

and this in "Custom CSS code":

```css
.loginDisclaimerContainer,
.loginDisclaimer {
  width: 100%;
  margin: 0;
}
```

### SSO-only login page

This login page offers SSO, an "Enter a TV code" button for [Quick Connect](#android-tv-and-other-quick-connect-clients), and a "Local account" link that opens Jellyfin's own form for local users such as the admin.

"Login disclaimer":

<!-- prettier-ignore -->
```html
<div class="sso-actions">
<form action="/sso/OID/start/PROVIDER_NAME" method="get"><button type="submit" class="sso-primary">Sign in with SSO</button></form>
<form class="sso-tv" action="/sso/OID/start/PROVIDER_NAME" method="get"><input type="hidden" name="quickConnect" value="true"><button type="submit">Enter a TV code</button></form>
<p class="sso-hint">On the TV, choose Quick Connect. Then tap “Enter a TV code” on your phone.</p>
<input type="checkbox" id="local-login"><label for="local-login" class="sso-local">Local account</label>
</div>
```

"Custom CSS code":

```css
#loginPage .padded-bottom-page {
  display: flex;
  flex-direction: column;
  align-items: center;
}
#loginPage .readOnlyContent {
  order: -1;
  width: 100%;
  max-width: 24em;
  margin: 0 !important;
}
#loginPage .manualLoginForm {
  width: 100%;
  max-width: 24em;
  margin-top: 1em;
}
.loginDisclaimerContainer,
.loginDisclaimer {
  width: 100%;
  margin: 0;
}

#loginPage .visualLoginForm,
#loginPage .manualLoginForm,
#loginPage .sectionTitle,
#loginPage .checkboxContainer,
#loginPage .btnCancel,
#loginPage .btnManual,
#loginPage .btnQuick,
#loginPage .btnForgotPassword,
#loginPage .btnSelectServer,
#local-login {
  display: none !important;
}
#loginPage:has(#local-login:checked) .manualLoginForm {
  display: block !important;
}

.sso-actions {
  display: flex;
  flex-direction: column;
  gap: 0.75em;
  text-align: center;
}
.sso-actions form {
  margin: 0;
}
.sso-actions button {
  width: 100%;
  padding: 0.9em;
  border: 0;
  border-radius: 0.3em;
  cursor: pointer;
  font: inherit;
  font-weight: 600;
  color: inherit;
  background: rgba(255, 255, 255, 0.08);
}
.sso-actions button:hover {
  background: rgba(255, 255, 255, 0.15);
}
.sso-actions .sso-primary {
  background: #00a4dc;
  color: #fff;
  font-size: 1.1em;
}
.sso-actions .sso-primary:hover {
  background: #0b8fc2;
}
.sso-hint,
.sso-local {
  font-size: 0.85em;
  opacity: 0.6;
}
.sso-hint {
  margin: 0;
}
.sso-local {
  margin-top: 1.5em;
  cursor: pointer;
  text-decoration: underline;
}

.layout-tv #loginPage .btnQuick:not(.hide) {
  display: block !important;
  margin: 0 0 0.75em;
}
.layout-tv .sso-tv,
.layout-tv .sso-hint {
  display: none;
}
```

The last two rules apply in Jellyfin's TV layout: the TV shows "Use Quick Connect" instead of the phone-side button. To preview it in a browser, set Settings → Display → Display mode to TV and sign out.

### Android TV and other Quick Connect clients

Native TV apps cannot open the provider's sign-in page. Sign them in from a phone instead (OpenID providers only):

1. Enable Quick Connect under Dashboard → General.
2. On the TV, choose Quick Connect. It shows a code.
3. On a phone, open `https://jellyfin.example.com/sso/OID/start/PROVIDER_NAME?quickConnect=true` and sign in.
4. Enter the TV's code. The TV signs in as your SSO user, with the same roles and folders as a web sign-in.

The sign-in must finish within 5 minutes, in the browser that started it. A wrong code can be retried twice. To sign a TV out, remove it under Dashboard → Devices.

The [SSO-only login page](#sso-only-login-page) has an "Enter a TV code" button that starts this flow.

### SAML

Example for adding a SAML configuration with the API using [curl](https://curl.se/):

`curl -v -X POST -H "Content-Type: application/json" -d '{"samlEndpoint": "https://keycloak.example.com/realms/test/protocol/saml", "samlClientId": "jellyfin-saml", "samlCertificate": "Very long base64 encoded string here", "enabled": true, "enableAuthorization": true, "enableAllFolders": false, "enabledFolders": [], "adminRoles": ["jellyfin-admin"], "roles": ["allowed-to-use-jellyfin"], "enableFolderRoles": true, "folderRoleMapping": [{"role": "allowed-to-watch-movies", "folders": ["cc7df17e2f3509a4b5fc1d1ff0a6c4d0", "f137a2dd21bbc1b99aa5c0f6bf02a805"]}]}' "https://myjellyfin.example.com/sso/SAML/Add/PROVIDER_NAME?ApiKey=API_KEY_HERE"`

Make sure that the JSON is the same as the configuration you would like.

The SAML provider needs the following configuration (Keycloak shown; other providers name these settings differently):

- Sign Documents on
- Sign Assertions off
- Client Signature Required off
- Redirect URI: [https://myjellyfin.example.com/sso/SAML/post/PROVIDER_NAME](https://myjellyfin.example.com/sso/SAML/post/PROVIDER_NAME)
- Base URL: [https://myjellyfin.example.com](https://myjellyfin.example.com)
- Master SAML processing URL: [https://myjellyfin.example.com/sso/SAML/post/PROVIDER_NAME](https://myjellyfin.example.com/sso/SAML/post/PROVIDER_NAME)

Replace `PROVIDER_NAME` with the provider name you chose.

### OpenID

Example for adding an OpenID configuration with the API using [curl](https://curl.se/)

`curl -v -X POST -H "Content-Type: application/json" -d '{"oidEndpoint": "https://keycloak.example.com/realms/test", "oidClientId": "jellyfin-oid", "oidSecret": "short secret here", "enabled": true, "enableAuthorization": true, "enableAllFolders": false, "enabledFolders": [], "adminRoles": ["jellyfin-admin"], "roles": ["allowed-to-use-jellyfin"], "enableFolderRoles": true, "folderRoleMapping": [{"role": "allowed-to-watch-movies", "folders": ["cc7df17e2f3509a4b5fc1d1ff0a6c4d0", "f137a2dd21bbc1b99aa5c0f6bf02a805"]}], "roleClaim": "realm_access", "oidScopes" : [""]}' "https://myjellyfin.example.com/sso/OID/Add/PROVIDER_NAME?ApiKey=API_KEY_HERE"`

The OpenID provider needs the following configuration (Keycloak shown):

- Access Type: Confidential
- Standard Flow Enabled
- Redirect URI: [https://myjellyfin.example.com/sso/OID/redirect/PROVIDER_NAME](https://myjellyfin.example.com/sso/OID/redirect/PROVIDER_NAME)
- Base URL: [https://myjellyfin.example.com](https://myjellyfin.example.com)

Replace `PROVIDER_NAME` with the provider name you chose.

## API Endpoints

The API is all done from a base URL of `/sso/`

### SAML

#### Flow

- POST `SAML/post/PROVIDER_NAME`: This is the SAML POST endpoint (assertion consumer). It accepts a form response from the SAML provider and returns HTML and JavaScript for the client to log in with a given provider name.
- GET `SAML/start/PROVIDER_NAME`: This is the SAML initiator: it will begin the authorization flow for SAML with a given provider name.
- POST `SAML/Auth/PROVIDER_NAME`: This is the SAML client-side API: the HTML and JavaScript client will call this endpoint to receive Jellyfin credentials given a provider name. Post format is in JSON with the following keys:
  - `deviceId`: string. Device ID.
  - `deviceName`: string. Device name.
  - `appName`: string. App name.
  - `appVersion`: string. App version.
  - `data`: string. The signed SAML XML request. Used to verify a request.

#### Configuration

These all require an administrator API key. Append it to the end of the request: `curl "http://myjellyfin.example.com/sso/SAML/Get?ApiKey=API_KEY_HERE"`

- POST `SAML/Add/PROVIDER_NAME`: This adds or overwrites a configuration for SAML for the given provider name. It accepts JSON with the following keys and format:
  - `samlEndpoint`: string. The SAML endpoint.
  - `samlClientId`: string. The SAML client ID.
  - `samlCertificate`: string. The base64 encoded SAML certificate.
  - `enabled`: boolean. Determines if the provider is enabled or not.
  - `enableAuthorization`: boolean: Determines if the plugin sets permissions for the user. If false, the user will start with no permissions and an administrator will add permissions. If disabled, then the permissions of users will not be modified and the Jellyfin defaults will be used instead.
  - `enableAllFolders`: boolean. Determines if the client logging in is allowed access to all folders.
  - `enabledFolders`: array of strings. If `enableAllFolders` is set to false, then this will be used to determine what folders the users who log in through this provider are allowed to use.
  - `roles`: array of strings. This validates the SAML response against the `Role` attribute. If a user has any of these roles, then the user is authenticated. Leave blank to disable role checking.
  - `adminRoles`: array of strings. This uses SAML response's `Role` attributes. If a user has any of these roles, then the user is an admin. Leave blank to disable (default is to not enable admin permissions).
  - `enableFolderRoles`: boolean. Determines if role-based folder access should be used.
  - `folderRoleMapping`: object in the format "role": string and "folders": array of strings. The user with this role will have access to the following folders if `enableFolderRoles` is enabled. To get the IDs of the folders, GET the `/Library/MediaFolders` URL with an API key. Look for the `Id` attribute.
  - `enableLiveTvRoles`: boolean. Determines if role-based Live TV access should be used.
  - `liveTvRoles`: array of strings. If `enableLiveTvRoles` is enabled, then the user's roles will be checked against these. If the user is granted permission, then the user will be able to view Live TV.
  - `liveTvManagementRoles`: array of strings. If `enableLiveTvRoles` is enabled, then the user's roles will be checked against these. If the user is granted permission, then the user will be able to manage Live TV.
  - `enableLiveTv`: boolean. Whether to allow Live TV by default. This applies even if `enableLiveTvRoles` is enabled.
  - `enableLiveTvManagement`: boolean. Whether to allow Live TV management by default. This applies even if `enableLiveTvRoles` is enabled.
  - `defaultProvider`: string. The set provider then gets assigned to the user after they have logged in. If it is not set, nothing is changed. With this, a user can login with SSO but is still able to log in via other providers later. See the `Unregister` endpoint.
  - `schemeOverride`: string. Sets the scheme for URLs used. Can be useful if the plugin refuses to use HTTPS URLs.
  - `portOverride`: integer. Sets the port for URLs used.
- GET `SAML/Del/PROVIDER_NAME`: This removes a configuration for SAML for a given provider name.
- GET `SAML/Get`: Lists the configurations currently available.

### OpenID

#### Flow

- GET `OID/redirect/PROVIDER_NAME`: This is the OpenID callback path. This will return HTML and JavaScript for the client to login with a given provider name.
- GET `OID/start/PROVIDER_NAME`: This is the OpenID initiator: it will begin the authorization flow for OpenID with a given provider name. Add `?quickConnect=true` to sign in a Quick Connect device instead of this browser: the callback then redirects to the code form.
- GET `OID/QuickConnect/PROVIDER_NAME?state=STATE`: The Quick Connect code form for a flow signed in at the provider. Only the browser that started the flow can open it.
- POST `OID/QuickConnect/PROVIDER_NAME`: Posted by that form (form-encoded `state` and `code`). Authorizes the Quick Connect request with that code for the signed-in user. One device per sign-in; submitting again shows the confirmation.
- POST `OID/Auth/PROVIDER_NAME`: This is the OpenID client-side API: the HTML and JavaScript client will call this endpoint to receive Jellyfin credentials for a given provider name. Post format is in JSON with the following keys:
  - `deviceId`: string. Device ID.
  - `deviceName`: string. Device name.
  - `appName`: string. App name.
  - `appVersion`: string. App version.
  - `data`: string. The OpenID state. Used to verify a request.

#### Configuration

These all require an administrator API key. Append it to the end of the request: `curl "http://myjellyfin.example.com/sso/OID/Get?ApiKey=API_KEY_HERE"`

- POST `OID/Add/PROVIDER_NAME`: This adds or overwrites a configuration for OpenID with a given provider name. It accepts JSON with the following keys and format:
  - `oidEndpoint`: string. The OpenID endpoint. Must have a `.well-known` path available.
  - `oidClientId`: string. The OpenID client ID.
  - `oidSecret`: string. The OpenID secret.
  - `enabled`: boolean. Determines if the provider is enabled or not.
  - `enableAuthorization`: boolean: Determines if the plugin sets permissions for the user. If false, the user will start with no permissions and an administrator will add permissions. If disabled, then the permissions of users will not be modified and the Jellyfin defaults will be used instead.
  - `enableAllFolders`: boolean. Determines if the client logging in is allowed access to all folders.
  - `enabledFolders`: array of strings. If `enableAllFolders` is set to false, then this will be used to determine what folders the users who log in through this provider are allowed to use.
  - `roles`: array of strings. This validates the OpenID response against the claim set in `roleClaim`. If a user has any of these roles, then the user is authenticated. Leave blank to disable role checking.
  - `adminRoles`: array of strings. This uses the OpenID response against the claim set in `roleClaim`. If a user has any of these roles, then the user is an admin. Leave blank to disable (default is to not enable admin permissions).
  - `enableFolderRoles`: boolean. Determines if role-based folder access should be used.
  - `folderRoleMapping`: object in the format "role": string and "folders": array of strings. The user with this role will have access to the following folders if `enableFolderRoles` is enabled. To get the IDs of the folders, GET the `/Library/MediaFolders` URL with an API key. Look for the `Id` attribute.
  - `enableLiveTvRoles`: boolean. Determines if role-based Live TV access should be used.
  - `liveTvRoles`: array of strings. If `enableLiveTvRoles` is enabled, then the user's roles will be checked against these. If the user is granted permission, then the user will be able to view Live TV.
  - `liveTvManagementRoles`: array of strings. If `enableLiveTvRoles` is enabled, then the user's roles will be checked against these. If the user is granted permission, then the user will be able to manage Live TV.
  - `enableLiveTv`: boolean. Whether to allow Live TV by default. This applies even if `enableLiveTvRoles` is enabled.
  - `enableLiveTvManagement`: boolean. Whether to allow Live TV management by default. This applies even if `enableLiveTvRoles` is enabled.
  - `roleClaim`: string. This is the value in the OpenID response to check for roles. For Keycloak, it is `realm_access.roles` by default. The first element is the claim type, the subsequent values are to parse the JSON of the claim value. Use a "\\." to denote a literal ".". This expects a list of strings from the OIDC server.
  - `oidScopes` : array of strings. Each contains an additional scope name to include in the OIDC request.
    - For some OIDC providers (For example, [authelia](https://github.com/9p4/jellyfin-plugin-sso/issues/23#issuecomment-1112237616)), additional scopes may be required in order to validate group membership in role claim.
    - Leave empty to only request the default scopes.
  - `defaultProvider`: string. The set provider then gets assigned to the user after they have logged in. If it is not set, nothing is changed. With this, a user can login with SSO but is still able to log in via other providers later. See the `Unregister` endpoint.
  - `defaultUsernameClaim`: string. The provider will use the claim to create the users' usernames. If not set, it fallbacks to `preferred_username`.
  - `avatarUrlFormat`: string. The URL format for the users avatars. OIDC claims can be used by using the `@{claim_type}` syntax. If not set, the avatars won't change.
  - `disableHttps`: boolean. Determines whether the OpenID discovery endpoint requires HTTPS.
  - `doNotValidateEndpoints`: boolean. Determines whether the OpenID discovery process will validate endpoints. This may be required for Google.
  - `doNotValidateIssuerName`: boolean. Determines whether the OpenID discovery process will validate the OpenID issuer name.
  - `schemeOverride`: string. Sets the scheme for URLs used. Can be useful if the plugin refuses to use HTTPS URLs.
  - `portOverride`: integer. Sets the port for URLs used.
  - `disablePushedAuthorization`: boolean. Sends the authorization request through the browser even when the provider supports pushed authorization requests (PAR). Less secure; only for providers with broken PAR support.
  - `doNotLoadProfile`: boolean. Skips the UserInfo endpoint and uses only the claims in the ID token.
- GET `OID/Del/PROVIDER_NAME`: This removes a configuration for OpenID for a given provider name.
- GET `OID/Get`: Lists the configurations currently available.
- GET `OID/States`: Lists currently active OpenID flows in progress.

### Account Linking

Used by the self-service page at `/SSOViews/linking`. These require signing in as that user or as an administrator.

- POST `{mode}/Link/{provider}/{jellyfinUserId}`: Links the SSO account from a completed sign-in flow to the Jellyfin user. `mode` is `SAML` or `OID`; the body is the same JSON as `SAML/Auth` and `OID/Auth`.
- DELETE `{mode}/Link/{provider}/{jellyfinUserId}/{canonicalName}`: Removes a link.
- GET `saml/links/{jellyfinUserId}`, GET `oid/links/{jellyfinUserId}`: Lists the user's links per provider.

### Misc

- GET `SAML/GetNames`, GET `OID/GetNames`: Lists the configured provider names. No authentication required.
- POST `Unregister/username`: This "unregisters" a user from SSO. A JSON-formatted string must be posted with the new authentication provider. To reset to the default provider, use `Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider` like so: `curl -X POST -H "Content-Type: application/json" -d '"Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider"' "https://myjellyfin.example.com/sso/Unregister/username?ApiKey=API_KEY_HERE"`

## Limitations

Logging in with an SSO account that has the same username as an existing Jellyfin account will override the permissions for the user. Use caution when overriding the administrator account!

There is no logout callback. Logging out of Jellyfin will log you out of Jellyfin only, instead of the SSO provider as well.

# Contributing

## Dependencies

Building requires the .NET 10 SDK; CI uses the latest 10.0.x. A Nix flake is included: run `nix develop` for a shell with the SDK and Prettier.

## Building

Run `dotnet publish .` in the `SSO-Auth` directory. Copy the `SSO-Auth.dll`, `Duende.IdentityModel.OidcClient.dll` and `Duende.IdentityModel.dll` files from `bin/Release/net10.0/publish` to a new folder in your Jellyfin configuration: `config/plugins/sso`.

Run the tests with `dotnet test SSO-Auth.slnx`. Compiler and analyzer warnings fail the build (`Directory.Build.props`); NuGet vulnerability advisories stay warnings.

## Releasing

This plugin uses [JPRM](https://github.com/oddstr13/jellyfin-plugin-repository-manager) to build the plugin. Refer to the documentation there to install JPRM.

Build the zipped plugin with `cp build.yaml SSO-Auth/ && jprm --verbosity=debug plugin build SSO-Auth`.
JPRM does not recognise `.slnx`, so it is pointed at the project directory and
needs `build.yaml` beside the project file; the root copy is the source of truth.

### CI Releases

Pull requests are built and tested, and the packaged zip is attached to the run
as an artifact.

Publishing a GitHub release builds the zip, attaches it with checksums, and
regenerates `manifest.json` on the `manifest-release` branch.

To install releases from your own fork, follow [Installing](#installing) with
`danbro96` in the manifest URL replaced by your GitHub user.

## Credits and Thanks

The plugin was written upstream by [9p4](https://github.com/9p4), who had [requested this functionality in Jellyfin](https://github.com/jellyfin/jellyfin/issues/2012) years earlier. The admin page was added upstream by [strazto](https://github.com/strazto) in [#18](https://github.com/9p4/jellyfin-plugin-sso/pull/18) and [#27](https://github.com/9p4/jellyfin-plugin-sso/pull/27). [Pfuenzle](https://github.com/Pfuenzle) suggested the approach that lets sign-in work without opening the web UI first ([issue #5](https://github.com/9p4/jellyfin-plugin-sso/issues/5#issuecomment-1041864820)).

The plugin builds on:

- the [Jellyfin LDAP plugin](https://github.com/jellyfin/jellyfin-plugin-ldapauth), its starting point
- the [AspNet SAML](https://github.com/jitbit/AspNetSaml/) library for SAML (patched to work with Base64 on non-Windows machines)
- the [Duende IdentityModel OIDC Client](https://github.com/DuendeSoftware/foss) library for OpenID
