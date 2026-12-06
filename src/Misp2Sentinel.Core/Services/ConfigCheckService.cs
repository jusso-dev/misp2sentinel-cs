using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

public sealed class ConfigCheckService
{
    private readonly Misp2SentinelOptions _options;
    private readonly IMispClient? _mispClient;
    private readonly ITaxiiClient? _taxiiClient;
    private readonly IEntraTokenProvider _tokenProvider;
    private readonly ILogger<ConfigCheckService> _logger;

    public ConfigCheckService(
        Misp2SentinelOptions options,
        IMispClient? mispClient,
        IEntraTokenProvider tokenProvider,
        ILogger<ConfigCheckService> logger,
        ITaxiiClient? taxiiClient = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _mispClient = mispClient;
        _taxiiClient = taxiiClient;
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<ConfigCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        var result = new ConfigCheckResult
        {
            MispChecked = _mispClient is not null && _options.HasMispConfigured,
            TaxiiChecked = _taxiiClient is not null && _options.HasTaxiiConfigured,
        };

        // Test MISP connectivity if configured
        if (result.MispChecked)
        {
            _logger.LogInformation("Testing MISP connectivity ({Domain})", _options.Misp.Domain);
            try
            {
                var events = await _mispClient!.SearchEventsAsync(
                    _options.Misp.EventFilters,
                    limit: 1,
                    page: 1,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                result.MispOk = true;
                if (events.Count > 0)
                {
                    result.SampleEventInfo = events[0].Info;
                    result.MispMessage = $"MISP connection OK. Found sample event: {events[0].Info}";
                }
                else
                {
                    result.MispMessage = "MISP connection OK, but 0 events matched the current EventFilters.";
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result.MispOk = false;
                result.MispMessage = $"Unable to authenticate or query MISP: {ex.Message}";
                _logger.LogError(ex, "MISP connectivity check failed");
            }
        }
        else
        {
            result.MispMessage = "Skipped (MISP not configured).";
        }

        // Test TAXII connectivity if configured
        if (result.TaxiiChecked)
        {
            _logger.LogInformation("Testing TAXII connectivity");
            try
            {
                if (!string.IsNullOrWhiteSpace(_options.Taxii.DiscoveryUrl))
                {
                    var discovery = await _taxiiClient!.DiscoverAsync(cancellationToken).ConfigureAwait(false);
                    var rootsCount = discovery?.ApiRoots?.Count ?? (string.IsNullOrWhiteSpace(discovery?.Default) ? 0 : 1);
                    result.TaxiiOk = true;
                    result.TaxiiMessage = $"TAXII discovery OK ({discovery?.Title ?? "TAXII Server"}, {rootsCount} API root(s)).";
                }
                else if (!string.IsNullOrWhiteSpace(_options.Taxii.ApiRootUrl))
                {
                    var cols = await _taxiiClient!.GetCollectionsAsync(_options.Taxii.ApiRootUrl, cancellationToken)
                        .ConfigureAwait(false);
                    result.TaxiiOk = true;
                    result.TaxiiMessage = $"TAXII API root OK ({cols.Count} collection(s)).";
                }
                else
                {
                    var fetched = await _taxiiClient!.FetchAllObjectsAsync(cancellationToken).ConfigureAwait(false);
                    result.TaxiiOk = true;
                    result.TaxiiMessage = $"TAXII endpoint OK (fetched {fetched.Objects.Count} object(s)).";
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result.TaxiiOk = false;
                result.TaxiiMessage = $"Unable to connect to TAXII server: {ex.Message}";
                _logger.LogError(ex, "TAXII connectivity check failed");
            }
        }

        // Test Azure / Microsoft Entra OAuth2 connectivity
        var auth = _options.Tenants.Count > 0
            ? _options.CloneForTenant(_options.Tenants[0]).Microsoft
            : _options.Microsoft;

        _logger.LogInformation("Testing Microsoft Entra authentication (Tenant: {Tenant})", auth.Tenant);
        try
        {
            var token = await _tokenProvider.GetAccessTokenAsync(auth, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(token))
            {
                result.AzureOk = true;
                result.AzureMessage = "Azure connection OK. Obtained Microsoft Entra access token.";
            }
            else
            {
                result.AzureOk = false;
                result.AzureMessage = "Azure connection not OK. Empty access token received.";
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.AzureOk = false;
            result.AzureMessage = $"Azure connection not OK: {ex.Message}";
            _logger.LogError(ex, "Azure connectivity check failed");
        }

        return result;
    }
}
