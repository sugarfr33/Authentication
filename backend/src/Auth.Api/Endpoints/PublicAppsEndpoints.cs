using Auth.Contracts.Responses;
using Auth.Services.ClientApplications;
using Microsoft.Net.Http.Headers;

namespace Auth.Api.Endpoints;

/// <summary>
/// The signed-out page's app list (docs/client-applications.md, "Signed-out page"): anonymous, GET only, per-IP rate
/// limit (kind PublicApps). Only the name and home URL of active applications an admin chose to show; nothing else
/// about an application leaves through here.
/// </summary>
internal sealed class PublicAppsEndpoints : IEndpointModule
{
    public const string SignedOutPath = "/api/v1/apps/signed-out";

    /// <summary>The list changes only by an admin; a short public cache is fine and keeps the anonymous route cheap.</summary>
    public const string CacheControl = "public, max-age=300";

    public void Map(IEndpointRouteBuilder api)
    {
        api.MapGet("/apps/signed-out", async (IClientApplicationRegistry registry, HttpContext http, CancellationToken cancellationToken) =>
        {
            IReadOnlyList<SignedOutApplicationResponse> list = await registry.ListSignedOutAsync(cancellationToken);
            http.Response.Headers[HeaderNames.CacheControl] = CacheControl;
            // Publicly cacheable, but CORS headers depend on the caller's Origin: a cache must keep them apart.
            http.Response.Headers.Append(HeaderNames.Vary, HeaderNames.Origin);
            return TypedResults.Ok(list);
        })
            .AllowAnonymous()
            .Produces<IReadOnlyList<SignedOutApplicationResponse>>();
    }
}
