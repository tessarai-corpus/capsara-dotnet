# Capsara SDK - .NET

The Capsara SDK for .NET sends and receives capsas: zero-knowledge encrypted envelopes for exchanging files and data between parties. All encryption happens in the SDK, so Capsara never sees your content or your keys.

## Install

Requires .NET 10.0 or later, or .NET Framework 4.8.

```bash
dotnet add package Capsara.SDK
```

## Example

Log in, send a capsa with one file to one recipient, then open a capsa and download its file. `privateKeyBundle` is your private key bundle, loaded from your own secure storage.

```csharp
using System;
using System.IO;
using Capsara.SDK;
using Capsara.SDK.Models;

var client = new CapsaraClient("https://capsara-env-api-url.com");
await client.LoginAsync(new AuthCredentials("party_...", "..."));
client.SetPrivateKey(privateKeyBundle);

// Send
var builder = await client.CreateCapsaBuilderAsync();
builder
    .AddRecipient("party_recipient1")
    .AddFile(FileInput.FromPath("./documents/policy.pdf"))
    .WithSubject("Policy documents")
    .WithExpiration(DateTimeOffset.UtcNow.AddDays(90));

var result = await client.SendCapsasAsync(new[] { builder });
Console.WriteLine($"Sent {result.Successful} capsa(s)");

// Receive
using (var capsa = await client.GetCapsaAsync("capsa_abc-123"))
{
    var file = capsa.Files[0];
    var download = await client.DownloadFileAsync(capsa.Id, file.FileId);
    File.WriteAllBytes(download.SafeFilename, download.Data);
}
```

## Documentation

The SDK docs are in the portal at [www.capsara.com/portal/developers](https://www.capsara.com/portal/developers).

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
