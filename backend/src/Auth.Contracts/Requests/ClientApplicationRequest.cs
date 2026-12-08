namespace Auth.Contracts.Requests;

/// <summary>
/// Create or update a client application. Lists are matched exactly: origins (<c>scheme://host[:port]</c>), redirect
/// and post-logout redirect URIs. The client id cannot change after creation. <c>RequireRole</c> (T30): only users
/// holding one of the application's own roles may sign in to it. Omitted (null): false on create, and on update the
/// current value is kept, so an older client that does not know the field never opens an application (T30 fix).
/// <c>HomeUrl</c> and <c>ShowOnSignedOut</c> (signed-out page app list): omitted (null) keeps the current value; an
/// empty <c>HomeUrl</c> clears it. The page lists an application only when it is active, shown and has a home URL.
/// </summary>
public sealed record ClientApplicationRequest(
    string ClientId,
    string Name,
    string Audience,
    IReadOnlyList<string> AllowedOrigins,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    bool? RequireRole = null,
    string? HomeUrl = null,
    bool? ShowOnSignedOut = null);
