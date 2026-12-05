using System.Globalization;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Logging;

/// <summary>
/// Emits Azure DevOps Pipelines logging commands (##vso[task.logissue], ##vso[task.setvariable])
/// when running inside Azure Pipelines (TF_BUILD=True) or explicitly enabled via --ado-logging.
/// </summary>
public sealed class AzureDevOpsLoggerProvider : ILoggerProvider
{
    private readonly TextWriter _output;
    private readonly LogLevel _minLevel;

    public AzureDevOpsLoggerProvider(LogLevel minLevel = LogLevel.Warning, TextWriter? output = null)
    {
        _minLevel = minLevel;
        _output = output ?? Console.Out;
    }

    public static bool IsRunningInAzurePipelines()
        => string.Equals(Environment.GetEnvironmentVariable("TF_BUILD"), "True", StringComparison.OrdinalIgnoreCase);

    public static void EmitSyncVariables(IReadOnlyList<RunStatistics> results, TextWriter? output = null)
    {
        var writer = output ?? Console.Out;
        var totalPushed = results.Sum(r => r.IndicatorsPushed);
        var totalSkipped = results.Sum(r => r.IndicatorsSkippedAlreadyPresent);
        var totalToIdsDeleted = results.Sum(r => r.ToIdsDeleted);
        var totalOutdatedDeleted = results.Sum(r => r.OutdatedDeleted);

        writer.WriteLine($"##vso[task.setvariable variable=MISP2SENTINEL_INDICATORS_PUSHED;isOutput=true]{totalPushed.ToString(CultureInfo.InvariantCulture)}");
        writer.WriteLine($"##vso[task.setvariable variable=MISP2SENTINEL_INDICATORS_SKIPPED;isOutput=true]{totalSkipped.ToString(CultureInfo.InvariantCulture)}");
        writer.WriteLine($"##vso[task.setvariable variable=MISP2SENTINEL_TOIDS_DELETED;isOutput=true]{totalToIdsDeleted.ToString(CultureInfo.InvariantCulture)}");
        writer.WriteLine($"##vso[task.setvariable variable=MISP2SENTINEL_OUTDATED_DELETED;isOutput=true]{totalOutdatedDeleted.ToString(CultureInfo.InvariantCulture)}");
    }

    public ILogger CreateLogger(string categoryName) => new AdoLogger(_minLevel, _output);

    public void Dispose()
    {
    }

    private sealed class AdoLogger(LogLevel minLevel, TextWriter output) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= minLevel && logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            var message = formatter(state, exception);
            if (exception is not null)
            {
                message = $"{message} ({exception.Message})";
            }

            var sanitized = message.Replace('\r', ' ').Replace('\n', ' ');

            if (logLevel >= LogLevel.Error)
            {
                output.WriteLine($"##vso[task.logissue type=error]{sanitized}");
            }
            else if (logLevel == LogLevel.Warning)
            {
                output.WriteLine($"##vso[task.logissue type=warning]{sanitized}");
            }
        }
    }
}
