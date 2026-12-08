namespace Auth.Contracts.Responses;

/// <summary>
/// One entry of the signed-out page's app list (anonymous): only the display name and the home URL of an active
/// application an admin chose to show. Never the client id, audience, origins, redirect URIs or roles.
/// </summary>
public sealed record SignedOutApplicationResponse(string Name, string HomeUrl);
