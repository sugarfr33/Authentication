using Auth.Contracts.Requests;
using Auth.Services.ClientApplications;

namespace Auth.UnitTests.ClientApplications;

/// <summary>T18: strict validation of client application settings (origins, redirect URIs, audience, caps).</summary>
public class ClientApplicationValidatorTests
{
    private const string DefaultAudience = "https://auth.example.test";

    private static readonly ClientApplicationValidator Production = new(requireHttps: true, DefaultAudience);
    private static readonly ClientApplicationValidator Development = new(requireHttps: false, DefaultAudience);

    [Fact]
    public void A_valid_request_is_normalized()
    {
        (ValidClientApplication? valid, IReadOnlyDictionary<string, string[]> errors) = Production.Validate(Request(
            origins: ["https://App.Example.com:8443/", "https://app.example.com:8443"],
            redirects: ["https://App.Example.com/callback?tenant=1"]));

        Assert.Empty(errors);
        Assert.Equal(["https://app.example.com:8443"], valid!.AllowedOrigins);
        Assert.Equal(["https://app.example.com/callback?tenant=1"], valid.RedirectUris);
        Assert.Equal("orders-spa", valid.ClientId);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("null")]
    [InlineData("https://*.example.com")]
    [InlineData("https://app.example.com/path")]
    [InlineData("https://app.example.com?x=1")]
    [InlineData("https://app.example.com#fragment")]
    [InlineData("https://user@app.example.com")]
    [InlineData("http://app.example.com")]
    [InlineData("http://localhost:5173")]
    [InlineData("javascript:alert(1)")]
    [InlineData("ftp://app.example.com")]
    [InlineData("app.example.com")]
    [InlineData("https://app.exa mple.com")]
    public void Bad_origins_are_refused_in_production(string origin)
    {
        (ValidClientApplication? valid, IReadOnlyDictionary<string, string[]> errors) = Production.Validate(Request(origins: [origin]));

        Assert.Null(valid);
        Assert.True(errors.ContainsKey("allowedOrigins"));
        Assert.DoesNotContain(errors["allowedOrigins"], m => m.Contains(origin, StringComparison.Ordinal) && origin.Length > 5);
    }

    [Theory]
    [InlineData("http://localhost:5173", true)]
    [InlineData("http://127.0.0.1:5173", true)]
    [InlineData("http://app.example.com", false)]
    public void Development_allows_plain_http_only_for_loopback(string origin, bool allowed) =>
        Assert.Equal(allowed, Development.Validate(Request(origins: [origin])).Valid is not null);

    [Theory]
    [InlineData("https://app.example.com/cb#x")]
    [InlineData("https://app.example.com/*")]
    [InlineData("https://*.example.com/cb")]
    [InlineData("//evil.example/cb")]
    [InlineData("/cb")]
    [InlineData("http://app.example.com/cb")]
    [InlineData("https://user:pass@app.example.com/cb")]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://app.example.com/a\\b")]
    public void Bad_redirect_uris_are_refused(string redirect)
    {
        Assert.Null(Production.Validate(Request(redirects: [redirect])).Valid);
        Assert.Null(Production.Validate(Request(postLogout: [redirect])).Valid);
    }

    [Theory]
    [InlineData("https://auth.example.test")]
    [InlineData("https://AUTH.example.test/")]
    [InlineData("orders")]
    [InlineData("")]
    [InlineData("api://orders#x")]
    [InlineData("api://*")]
    [InlineData("https://auth.example.test:443/")]
    [InlineData("file:///etc/orders")]
    [InlineData("http://orders.example.com")]
    [InlineData("javascript:alert(1)")]
    [InlineData("api://orders?tenant=1")]
    [InlineData("api://user@orders")]
    public void Bad_audiences_are_refused_including_this_APIs_own(string audience) =>
        Assert.True(Production.Validate(Request(audience: audience)).Errors.ContainsKey("audience"));

    [Theory]
    [InlineData("ab")]
    [InlineData("Orders")]
    [InlineData("-orders")]
    [InlineData("orders spa")]
    [InlineData("orders/spa")]
    public void Bad_client_ids_are_refused(string clientId) =>
        Assert.True(Production.Validate(Request(clientId: clientId)).Errors.ContainsKey("clientId"));

    /// <summary>T19 recheck L-C: the pattern is anchored with \z, and the stored id never keeps a trailing newline (it is trimmed first).</summary>
    [Theory]
    [InlineData("orders-spa\n")]
    [InlineData("orders-spa\r\n")]
    public void A_newline_suffix_never_reaches_the_stored_client_id(string clientId) =>
        Assert.Equal("orders-spa", Production.Validate(Request(clientId: clientId)).Valid!.ClientId);

    [Theory]
    [InlineData("orders\nspa")]
    [InlineData("orders\u2028spa")]
    public void An_embedded_line_break_is_refused(string clientId) =>
        Assert.True(Production.Validate(Request(clientId: clientId)).Errors.ContainsKey("clientId"));

    [Theory]
    [InlineData("API://Orders/", "api://orders")]
    [InlineData("https://Orders.Example.com:443/v1/", "https://orders.example.com/v1")]
    [InlineData("https://orders.example.com:8443", "https://orders.example.com:8443")]
    public void Audiences_are_stored_in_canonical_form(string audience, string canonical) =>
        Assert.Equal(canonical, Production.Validate(Request(audience: audience)).Valid!.Audience);

    [Fact]
    public void Lists_and_values_are_capped()
    {
        string[] eleven = [.. Enumerable.Range(0, 11).Select(i => "https://app" + i + ".example.com")];
        string longRedirect = "https://app.example.com/" + new string('a', 600);

        Assert.True(Production.Validate(Request(origins: eleven)).Errors.ContainsKey("allowedOrigins"));
        Assert.True(Production.Validate(Request(redirects: [longRedirect])).Errors.ContainsKey("redirectUris"));
        Assert.True(Production.Validate(Request(name: new string('n', 129))).Errors.ContainsKey("name"));
        Assert.True(Production.Validate(Request(audience: "api://" + new string('a', 260))).Errors.ContainsKey("audience"));
    }

    [Fact]
    public void A_home_url_is_kept_as_an_exact_url_empty_clears_and_omitted_keeps()
    {
        (ValidClientApplication? set, _) = Production.Validate(Request() with { HomeUrl = " https://Orders.Example.com/start ", ShowOnSignedOut = true });
        (ValidClientApplication? cleared, _) = Production.Validate(Request() with { HomeUrl = "  " });
        (ValidClientApplication? omitted, _) = Production.Validate(Request());

        Assert.Equal("https://orders.example.com/start", set!.HomeUrl);
        Assert.True(set.ShowOnSignedOut);
        Assert.Equal(string.Empty, cleared!.HomeUrl);
        Assert.Null(omitted!.HomeUrl);
        Assert.Null(omitted.ShowOnSignedOut);
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("http://orders.example.com/")]
    [InlineData("https://orders.example.com/#top")]
    [InlineData("https://user@orders.example.com/")]
    [InlineData("https://*.example.com/")]
    [InlineData("/relative")]
    [InlineData("data:text/html,x")]
    public void A_bad_home_url_is_refused_without_echoing_it(string homeUrl)
    {
        (ValidClientApplication? valid, IReadOnlyDictionary<string, string[]> errors) = Production.Validate(Request() with { HomeUrl = homeUrl });

        Assert.Null(valid);
        Assert.DoesNotContain(errors["homeUrl"], m => m.Contains(homeUrl, StringComparison.Ordinal));
    }

    [Fact]
    public void A_loopback_http_home_url_is_allowed_only_in_development()
    {
        Assert.Equal("http://localhost:5173/", Development.Validate(Request() with { HomeUrl = "http://localhost:5173/" }).Valid!.HomeUrl);
        Assert.Null(Production.Validate(Request() with { HomeUrl = "http://localhost:5173/" }).Valid);
    }

    private static ClientApplicationRequest Request(
        string clientId = "orders-spa",
        string name = "Orders",
        string audience = "api://orders",
        string[]? origins = null,
        string[]? redirects = null,
        string[]? postLogout = null) =>
        new(clientId, name, audience, origins ?? ["https://orders.example.com"], redirects ?? ["https://orders.example.com/callback"], postLogout ?? []);
}
