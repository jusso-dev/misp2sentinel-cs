using Azure.Identity;
using Azure.Security.KeyVault.Secrets;

namespace Misp2Sentinel.Core.Configuration;

public interface IKeyVaultSecretResolver
{
    Task<string?> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default);
}

public sealed class KeyVaultSecretResolver : IKeyVaultSecretResolver
{
    public async Task<string?> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultName);
        ArgumentException.ThrowIfNullOrWhiteSpace(secretName);

        var uri = vaultName.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            ? new Uri(vaultName)
            : new Uri($"https://{vaultName}.vault.azure.net");

        var client = new SecretClient(uri, new DefaultAzureCredential());
        var response = await client.GetSecretAsync(secretName, cancellationToken: cancellationToken).ConfigureAwait(false);
        return response.Value?.Value;
    }
}
