using Misp2Sentinel.Core.Conversion;

namespace Misp2Sentinel.Tests;

public sealed class StixPatternConverterTests
{
    [Theory]
    [InlineData("filename", "malware.exe", "[file:name = 'malware.exe']")]
    [InlineData("filename", @"C:\Temp\it's_bad.exe", @"[file:name = 'C:\\Temp\\it\'s_bad.exe']")]
    [InlineData("md5", "d41d8cd98f00b204e9800998ecf8427e", "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']")]
    [InlineData("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "[file:hashes.'SHA1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']")]
    [InlineData("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "[file:hashes.'SHA256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']")]
    [InlineData("sha3-256", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "[file:hashes.'SHA3-256' = 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a']")]
    [InlineData("ssdeep", "3:abc:def", "[file:hashes.'SSDEEPWHIRLPOOL' = '3:abc:def']")]
    [InlineData("ja3-fingerprint-md5", "e7d705a3286e19ea42f587b344ee6865", "[ja3:value = 'e7d705a3286e19ea42f587b344ee6865']")]
    [InlineData("url", "https://evil.example/a?x=1", "[url:value = 'https://evil.example/a?x=1']")]
    [InlineData("domain", "evil.example", "[domain-name:value = 'evil.example']")]
    [InlineData("hostname", "c2.evil.example", "[domain-name:value = 'c2.evil.example']")]
    [InlineData("ip-src", "203.0.113.42", "[ipv4-addr:value = '203.0.113.42']")]
    [InlineData("ip-dst", "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']")]
    [InlineData("iban", "DE89370400440532013000", "DE89370400440532013000")]
    public void Convert_ProducesExpectedStixPattern(string attrType, string value, string expected)
    {
        var result = StixPatternConverter.Convert(attrType, value);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void Convert_StripsCompositePipeAttributes_WhenEnabled()
    {
        Assert.Equal("[file:name = 'dropper.dll']", StixPatternConverter.Convert("filename|sha256", "dropper.dll|deadbeef", removePipeFromAttribute: true));
        Assert.Equal("[domain-name:value = 'c2.example']", StixPatternConverter.Convert("domain|ip", "c2.example|198.51.100.1", removePipeFromAttribute: true));
        Assert.Equal("[ipv4-addr:value = '198.51.100.1']", StixPatternConverter.Convert("ip-dst|port", "198.51.100.1|443", removePipeFromAttribute: true));
    }

    [Fact]
    public void Convert_DoesNotStripCompositePipe_WhenDisabled()
    {
        Assert.Null(StixPatternConverter.Convert("filename|sha256", "dropper.dll|deadbeef", removePipeFromAttribute: false));
    }

    [Theory]
    [InlineData("ip-src", "not-an-ip")]
    [InlineData("ip-dst", "12345")]
    [InlineData("ip-dst", "10.0.0.0/24")]
    [InlineData("yara", "rule test { condition: true }")]
    [InlineData("sigma", "title: test")]
    public void Convert_ReturnsNullForUnsupportedOrInvalidValues(string attrType, string value)
    {
        Assert.Null(StixPatternConverter.Convert(attrType, value));
    }

    [Theory]
    [InlineData("[ipv4-addr:value = '203.0.113.42']", "ipv4-addr", "'203.0.113.42'")]
    [InlineData("[file:hashes.'SHA256' = 'abcd1234']", "file", "'abcd1234'")]
    [InlineData("[url:value = 'https://evil.example/?a=1&b=2']", "url", "'https://evil.example/?a=1&b=2'")]
    public void ExtractQueryPatternAndValue_ParsesStandardAndUrlPatterns(string stix, string expectedType, string expectedVal)
    {
        var parsed = StixPatternConverter.ExtractQueryPatternAndValue(stix);
        Assert.NotNull(parsed);
        Assert.Equal(expectedType, parsed.Value.PatternType);
        Assert.Equal(expectedVal, parsed.Value.Value);
    }
}
