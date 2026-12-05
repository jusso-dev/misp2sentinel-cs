using System.Net;
using System.Text;

namespace Misp2Sentinel.Tests.TestHelpers;

public sealed record RecordedRequest(HttpMethod Method, string Url, string? Body, Dictionary<string, string> Headers);

public sealed class FakeHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, string?, HttpResponseMessage> _handler;
    public List<RecordedRequest> Requests { get; } = [];

    public FakeHttpMessageHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> handler)
    {
        _handler = handler;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string? body = null;
        if (request.Content is not null)
        {
            body = await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in request.Headers)
        {
            headers[header.Key] = string.Join(", ", header.Value);
        }

        Requests.Add(new RecordedRequest(request.Method, request.RequestUri?.ToString() ?? string.Empty, body, headers));
        return _handler(request, body);
    }

    public static HttpResponseMessage JsonResponse(HttpStatusCode statusCode, string json)
    {
        return new HttpResponseMessage(statusCode)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }
}
