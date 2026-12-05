using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Misp2Sentinel.Core.Services;

var host = new HostBuilder()
    .ConfigureFunctionsWorkerDefaults()
    .ConfigureServices(services =>
    {
        services.AddSingleton<MultiTenantSyncRunner>();
    })
    .Build();

await host.RunAsync();
