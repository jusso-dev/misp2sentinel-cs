namespace Misp2Sentinel.Core.Constants;

public static class MispConstants
{
    public const string LogDirectoryName = "logs";
    public const string ParsedIndicatorsFileName = "parsed_indicators.txt";
    public const string SentinelResponseFileName = "sentinel_response.txt";

    public const string SentinelDefaultThreatType = "WatchList";
    public const string SentinelDefaultTlp = "tlp:clear";
    public const string MispConfidencePrefix = "misp:confidence-level";
    public const string LockheedMartinKillChainName = "lockheed-martin-cyber-kill-chain";

    public static readonly IReadOnlyDictionary<string, string> AttrMapping =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["AS"] = "networkSourceAsn",
            ["email-dst"] = "emailRecipient",
            ["email-src-display-name"] = "emailSenderName",
            ["email-subject"] = "emailSubject",
            ["email-x-mailer"] = "emailXMailer",
            ["filename"] = "fileName",
            ["malware-type"] = "malwareFamilyNames",
            ["mutex"] = "fileMutexName",
            ["port"] = "networkPort",
            ["published"] = "isActive",
            ["size-in-bytes"] = "fileSize",
            ["url"] = "url",
            ["user-agent"] = "userAgent",
            ["uuid"] = "externalId",
            ["domain"] = "domainName",
            ["hostname"] = "domainName",
        };

    public static readonly IReadOnlySet<string> MispHashTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "filename|authentihash",
        "filename|impfuzzy",
        "filename|imphash",
        "filename|md5",
        "filename|pehash",
        "filename|sha1",
        "filename|sha224",
        "filename|sha256",
        "filename|sha384",
        "filename|sha512",
        "filename|sha512/224",
        "filename|sha512/256",
        "filename|ssdeep",
        "filename|tlsh",
        "authentihash",
        "impfuzzy",
        "imphash",
        "md5",
        "pehash",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha512/224",
        "sha512/256",
        "ssdeep",
        "tlsh",
    };

    public static readonly IReadOnlySet<string> MispSpecialCaseTypes = BuildSpecialCaseTypes();

    public static readonly IReadOnlySet<string> DefaultCustomAttributes =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "iban",
        };

    public static readonly IReadOnlySet<string> MispActionableTypes = BuildActionableTypes();

    public static readonly IReadOnlyDictionary<string, string> StixHashAlgorithmMap =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["md5"] = "MD5",
            ["sha1"] = "SHA1",
            ["sha224"] = "SHA224",
            ["sha256"] = "SHA256",
            ["sha384"] = "SHA384",
            ["sha512"] = "SHA512",
            ["sha3-224"] = "SHA3-224",
            ["sha3-256"] = "SHA3-256",
            ["sha3-384"] = "SHA3-384",
            ["sha3-512"] = "SHA3-512",
            ["ssdeep"] = "SSDEEPWHIRLPOOL",
        };

    public static readonly IReadOnlyDictionary<string, string> TlpMarkingObjectDefinition =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["tlp:white"] = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
            ["tlp:clear"] = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
            ["tlp:green"] = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
            ["tlp:amber"] = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
            ["tlp:amber+strict"] = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
            ["tlp:red"] = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
        };

    public static readonly IReadOnlyDictionary<string, string> KillChainMarkingObjectDefinition =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Reconnaissance"] = "stix:TTP-445b4827-3cca-42bd-8421-f2e947133c16",
            ["Weaponization"] = "stix:TTP-445b4827-3cca-42bd-8421-f2e947133c16",
            ["Delivery"] = "stix:TTP-79a0e041-9d5f-49bb-ada4-8322622b162d",
            ["Exploitation"] = "stix:TTP-f706e4e7-53d8-44ef-967f-81535c9db7d0",
            ["Installation"] = "stix:TTP-e1e4e3f7-be3b-4b39-b80a-a593cfd99a4f",
            ["Command and Control"] = "stix:TTP-d6dc32b9-2538-4951-8733-3cb9ef1daae2",
            ["Actions on Objectives"] = "stix:TTP-786ca8f9-2d9a-4213-b38e-399af4a2e5d6",
        };

    public static readonly IReadOnlyList<string> DefaultMispTagsIgnore =
    [
        "tlp:",
        "misp-galaxy:",
        "Threat-Report",
        "misp:tool=\"MISP-STIX-Converter\"",
        "misp:to_ids=\"True\"",
        "misp:to_ids=\"False\"",
        "misp:category=",
        "misp:name=",
        "misp:meta-category=",
        "misp:type=",
    ];

    public static readonly IReadOnlyDictionary<string, int> MispConfidenceMatches =
        new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["completely-confident"] = 100,
            ["usually-confident"] = 75,
            ["fairly-confident"] = 50,
            ["confidence-cannot-be-evalued"] = 50,
            ["rarely-confident"] = 25,
            ["unconfident"] = 0,
        };

    public static readonly IReadOnlyDictionary<int, string> MispAnalysis =
        new Dictionary<int, string>
        {
            [0] = "Initial",
            [1] = "Ongoing",
            [2] = "Completed",
        };

    public static readonly IReadOnlyDictionary<int, string> MispThreatLevel =
        new Dictionary<int, string>
        {
            [1] = "High",
            [2] = "Medium",
            [3] = "Low",
            [4] = "Undefined",
        };

    public static IReadOnlySet<string> GetAcceptedMispTypes(IEnumerable<string>? customAttributes = null)
    {
        var set = new HashSet<string>(MispActionableTypes, StringComparer.OrdinalIgnoreCase);
        foreach (var custom in customAttributes ?? DefaultCustomAttributes)
        {
            if (!string.IsNullOrWhiteSpace(custom))
            {
                set.Add(custom.Trim());
            }
        }
        return set;
    }

    private static IReadOnlySet<string> BuildSpecialCaseTypes()
    {
        var set = new HashSet<string>(MispHashTypes, StringComparer.OrdinalIgnoreCase)
        {
            "url",
            "ip-dst",
            "ip-src",
            "domain|ip",
            "email-src",
            "ip-dst|port",
            "ip-src|port",
            "ja3-fingerprint-md5",
        };
        return set;
    }

    private static IReadOnlySet<string> BuildActionableTypes()
    {
        var set = new HashSet<string>(AttrMapping.Keys, StringComparer.OrdinalIgnoreCase);
        set.UnionWith(MispSpecialCaseTypes);
        return set;
    }
}
