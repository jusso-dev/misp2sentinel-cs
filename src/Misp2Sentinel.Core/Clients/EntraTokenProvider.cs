using System.Text.Json;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Configuration;

namespace Misp2Sentinel.Core.Clients;

public interface IEntraTokenProvider
{
    Task<string> GetAccessTokenAsync(MicrosoftAuthOptions auth, CancellationToken cancellationToken = default);
}

public sealed class EntraTokenProvider : IEntraTokenProvider, IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly ILogger<EntraTokenProvider> _logger;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private string? _cachedKey;
    private string? _cachedToken;
    private DateTimeOffset _expiresAtUtc = DateTimeOffset.MinValue;

    public EntraTokenProvider(
        ILogger<EntraTokenProvider> logger,
        HttpClient? httpClient = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            _ownsHttpClient = true;
        }
    }

    public async Task<string> GetAccessTokenAsync(MicrosoftAuthOptions auth, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);

        var authorityHost = string.IsNullOrWhiteSpace(auth.AuthorityHost)
            ? "https://login.microsoftonline.com"
            : auth.AuthorityHost.TrimEnd('/');
        var cacheKey = $"{authorityHost}|{auth.Tenant}|{auth.ClientId}|{auth.Scope}";
        var now = _utcNow();
        if (_cachedToken is not null &&
            string.Equals(_cachedKey, cacheKey, StringComparison.Ordinal) &&
            now < _expiresAtUtc)
        {
            return _cachedToken;
        }

        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            now = _utcNow();
            if (_cachedToken is not null &&
                string.Equals(_cachedKey, cacheKey, StringComparison.Ordinal) &&
                now < _expiresAtUtc)
            {
                return _cachedToken;
            }

            var tokenUrl = $"{authorityHost}/{auth.Tenant}/oauth2/v2.0/token";
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = auth.ClientId,
                ["scope"] = auth.Scope,
                ["client_secret"] = auth.ClientSecret,
                ["grant_type"] = "client_credentials",
            });

            using var response = await _httpClient.PostAsync(tokenUrl, content, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(body);
            }
            catch (JsonException ex)
            {
                var snippet = body.Length > 300 ? body[..300] : body;
                _logger.LogError(
                    ex,
                    "Microsoft Entra token endpoint returned non-JSON response (HTTP {StatusCode}): {Body}",
                    (int)response.StatusCode,
                    snippet);
                throw new InvalidOperationException(
                    $"Microsoft Entra token endpoint returned non-JSON response (HTTP {(int)response.StatusCode}): {snippet}",
                    ex);
            }

            using (doc)
            {
                var root = doc.RootElement;

                if (root.TryGetProperty("access_token", out var tokenProp) &&
                    tokenProp.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(tokenProp.GetString()))
                {
                    var token = tokenProp.GetString()!;
                    var lifetimeSeconds = 3500;
                    if (root.TryGetProperty("expires_in", out var expProp) && expProp.TryGetInt32(out var expSec) && expSec > 120)
                    {
                        lifetimeSeconds = Math.Min(3500, expSec - 100);
                    }

                    _cachedKey = cacheKey;
                    _cachedToken = token;
                    _expiresAtUtc = _utcNow().AddSeconds(lifetimeSeconds);
                    return token;
                }

                if (root.TryGetProperty("error_description", out var errDescProp))
                {
                    var errMsg = errDescProp.GetString() ?? "Unknown OAuth error";
                    _logger.LogError("Failed to obtain Microsoft Entra access token: {Error}", errMsg);
                    throw new InvalidOperationException($"Failed to obtain Microsoft Entra access token: {errMsg}");
                }

                if (root.TryGetProperty("error", out var errProp))
                {
                    var errMsg = errProp.GetString() ?? "Unknown OAuth error";
                    _logger.LogError("Failed to obtain Microsoft Entra access token: {Error}", errMsg);
                    throw new InvalidOperationException($"Failed to obtain Microsoft Entra access token: {errMsg}");
                }

                _logger.LogError("No access_token found in Microsoft Entra token response (HTTP {StatusCode})", (int)response.StatusCode);
                throw new InvalidOperationException($"No access_token found in Microsoft Entra response (HTTP {(int)response.StatusCode}).");
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose()
    {
        _lock.Dispose();
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
