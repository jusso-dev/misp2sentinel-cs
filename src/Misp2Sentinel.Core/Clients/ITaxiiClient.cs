using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public interface ITaxiiClient
{
    Task<TaxiiDiscoveryResponse?> DiscoverAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<TaxiiCollection>> GetCollectionsAsync(
        string apiRootUrl,
        CancellationToken cancellationToken = default);

    Task<TaxiiFetchResult> FetchAllObjectsAsync(CancellationToken cancellationToken = default);
}
