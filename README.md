# Capsara SDK - .NET

A **capsa** is a zero-knowledge encrypted envelope for securely exchanging files and data between multiple parties. Each capsa is sealed with its own encryption key and can only be opened by the parties explicitly authorized to access it. Capsara never sees your content, your keys, or your metadata.

## Features

- **AES-256-GCM** encryption with unique keys per capsa
- **CAPSARA-PQ1** cryptographic suite, combining post-quantum and classical algorithms
- **Hybrid key wrap** for multi-party access: ML-KEM-1024 together with ECDH P-384
- **Two digital signatures** on every capsa, ML-DSA-87 and ECDSA P-384; both must verify
- **Compression** with gzip before encryption
- **Encrypted subject, body, and structured data**
- **Batch sending** with automatic chunking

## Requirements

- .NET 10.0 or later, or .NET Framework 4.8

The post-quantum and elliptic curve algorithms come from the `BouncyCastle.Cryptography` package, which the SDK depends on and NuGet installs with it. Random numbers, AES-256-GCM and hashing come from the platform.

Capsara uses NIST-standardized algorithms (ML-KEM-1024 from FIPS 203, ML-DSA-87 from FIPS 204, ECDH and ECDSA on P-384, AES-256-GCM, SHA-2 and SHA-3).

Version 3 of the SDK reads and writes capsas of the CAPSARA-PQ1 suite only. A capsa in an earlier format fails with `UNSUPPORTED_SUITE`, and a server that no longer accepts an older SDK answers it with `SDK_UPGRADE_REQUIRED` (`CapsaraException.SdkUpgradeRequiredCode`).

## Installation

```bash
dotnet add package Capsara.SDK
```

Or via the Package Manager Console:

```powershell
Install-Package Capsara.SDK
```

## Initialize the Client

```csharp
using Capsara.SDK;

var client = new CapsaraClient("https://capsara-env-api-url.com");
```

## Authentication

Authentication requires two steps: login with your credentials, then set your private key bundle for cryptographic operations.

### Login

```csharp
using Capsara.SDK.Models;

await client.LoginAsync(new AuthCredentials("party_...", "..."));
```

### Set Private Key

After logging in, set your private key bundle for signing and decryption. A party's key is a **key bundle**: a public key bundle that you register with Capsara, and a private key bundle that never leaves your environment. Generate one with `CapsaraClient.GenerateKeyBundle()` (or `GenerateKeyBundleAsync()`), store the private key bundle, then register the public key bundle with `AddPublicKeyAsync()`:

```csharp
var keyBundle = CapsaraClient.GenerateKeyBundle();

// Your code to store the private key bundle in secure storage (key vault, HSM, etc.)
StorePrivateKeyInSecureStorage(keyBundle.PrivateKeyBundle);

await client.AddPublicKeyAsync(keyBundle.PublicKeyBundle, keyBundle.PublicKeyFingerprint);
client.SetPrivateKey(keyBundle.PrivateKeyBundle);
```

The private key bundle is plaintext JSON text. The SDK does not encrypt it or protect it with a password: storing it securely is your application's job.

On later runs, load the private key bundle from your secure storage:

```csharp
// Your code to load the private key bundle from secure storage (key vault, HSM, etc.)
var privateKey = LoadPrivateKeyFromSecureStorage();

client.SetPrivateKey(privateKey);
```

`SetPrivateKey()` throws a `CapsaraException` with code `INVALID_PRIVATE_KEY` if the text is not a valid private key bundle.

## Sending Capsas

Use the `CapsaBuilder` to create capsas with recipients and files. Always use `SendCapsasAsync()` even for a single capsa since it handles encryption and batching efficiently.

```csharp
using System.Text;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;

try
{
    // Create a builder for each capsa you want to send
    var builder = await client.CreateCapsaBuilderAsync();

    // Add the recipient (one per capsa; their delegates are added automatically)
    builder.AddRecipient("party_recipient1");

    // Add files from path or bytes
    builder.AddFile(FileInput.FromPath("./documents/policy.pdf"));
    builder.AddFile(FileInput.FromData(
        Encoding.UTF8.GetBytes("Policy data here"),
        "policy-data.txt"
    ));

    // Add optional metadata
    builder.Subject = "Policy Documents - Q1 2025";
    builder.Body = "Please review the attached policy documents.";
    builder.WithStructured(new { PolicyNumber = "POL-12345", EffectiveDate = "2025-01-01" });

    // Set expiration
    builder.ExpiresAt = DateTimeOffset.UtcNow.AddDays(90);

    // Send
    var result = await client.SendCapsasAsync(new[] { builder });
    Console.WriteLine($"Sent {result.Successful} capsa(s)");

    // Each created capsa lists the parties it was encrypted to and the fingerprint of each key bundle
    foreach (var created in result.Created)
    {
        foreach (var recipient in created.RecipientKeyFingerprints)
        {
            Console.WriteLine($"{created.PackageId} -> {recipient.Party} ({recipient.Fingerprint})");
        }
    }

    if (result.Failed > 0)
    {
        Console.Error.WriteLine($"{result.Failed} capsas failed to send");
    }
}
catch (CapsaraException ex)
{
    Console.Error.WriteLine($"Failed to send: {ex.Code} {ex.Message}");
}
```

A **capsa** maps one-to-one with a *matter*, which is a unique combination of sender, recipient, client, and action. You can send multiple capsas in one call:

```csharp
var matter1 = await client.CreateCapsaBuilderAsync();
matter1.Subject = "Client 1 - New Home Policy";
matter1
    .AddRecipient("party_org_b")
    .AddFile(FileInput.FromPath("./policy.pdf"));

var matter2 = await client.CreateCapsaBuilderAsync();
matter2.Subject = "Client 1 - Auto Endorsement";
matter2.Body = "Endorsement effective 3/1. No documents required.";
matter2.AddRecipient("party_org_b");

await client.SendCapsasAsync(new[] { matter1, matter2 });
```

Each capsa goes to exactly one recipient, its principal. Multi-party access comes through that recipient's delegates, which the SDK adds automatically, each with its own encrypted key and acting for the recipient. A second `AddRecipient()` on the same builder throws, and a builder with no recipient is rejected before anything is sent. To send to yourself, pass your own party ID; your delegates are then included. To reach several recipients, create one builder per recipient and send them together in one batch. `SendResult` and `SendError` are in the `Capsara.SDK.Models` namespace:

```csharp
using System.Collections.Generic;
using Capsara.SDK.Models;

var builders = new List<CapsaBuilder>();
foreach (var recipient in new[] { "party_recipient1", "party_recipient2" })
{
    var builder = await client.CreateCapsaBuilderAsync();
    builder.Subject = "Policy Documents - Q1 2025";
    builder.ExpiresAt = DateTimeOffset.UtcNow.AddDays(90);
    builder
        .AddRecipient(recipient)
        .AddFile(FileInput.FromPath("./documents/policy.pdf"));
    builders.Add(builder);
}

var result = await client.SendCapsasAsync(builders.ToArray());
foreach (var error in result.Errors ?? Array.Empty<SendError>())
{
    // Code is the reason the capsa was rejected, e.g. DELEGATE_PRINCIPAL_MISMATCH
    Console.Error.WriteLine($"Capsa {error.Index} failed: {error.Error} ({error.Code})");
}
```

The SDK automatically splits large batches to stay within server limits. Call `GetLimitsAsync()` to read the current limits.

## Receiving Capsas

### List Capsas

```csharp
var response = await client.ListCapsasAsync(new CapsaListFilters
{
    Status = CapsaStatus.Active,
    Limit = 50
});

Console.WriteLine($"Found {response.Capsas.Length} capsas");

foreach (var capsa in response.Capsas)
{
    Console.WriteLine($"- {capsa.Id} ({capsa.Status})");
    Console.WriteLine($"  Created: {capsa.CreatedAt}");
    Console.WriteLine($"  From: {capsa.Creator}");
}

// Pagination
if (response.Pagination.HasMore)
{
    var nextPage = await client.ListCapsasAsync(new CapsaListFilters
    {
        After = response.Pagination.NextCursor
    });
}
```

### Get Capsa and Download Files

A file's `Filename` comes from the sender and is untrusted, so write each file under a directory you choose using `SafeFilename`, which is always a single, safe path segment (see `DecryptedFileResult.SanitizeFilename` for the rules). The decrypted capsa (`Capsara.SDK.Models.DecryptedCapsa`) holds its master key until it is disposed, so open it in a `using` block. The sample uses APIs available on both .NET 10.0 and .NET Framework 4.8:

```csharp
using System.IO;

var downloadDir = "downloads";

using (var capsa = await client.GetDecryptedCapsaAsync("capsa_abc-123"))
{
    Console.WriteLine($"Subject: {capsa.Subject}");
    Console.WriteLine($"Body: {capsa.Body}");
    Console.WriteLine($"Structured data: {capsa.StructuredJson}");

    // Fingerprint of the key bundle both signatures were verified against
    Console.WriteLine($"Signed with key: {capsa.CreatorKeyFingerprint}");

    // Download each file
    foreach (var file in capsa.Files)
    {
        var result = await client.DownloadFileAsync(capsa.Id, file.FileId);
        File.WriteAllBytes(Path.Combine(downloadDir, result.SafeFilename), result.Data);
    }
}
```

`GetDecryptedCapsaAsync()` verifies both signatures before it decrypts anything. `CreatorKeyFingerprint` is the fingerprint of the sender's key bundle they were verified against; compare it with a fingerprint you obtained from the sender to know which key signed the capsa.

Each download is checked against the file's signed hash before it is decrypted; bytes that are not the ones the sender signed fail with `FILE_HASH_MISMATCH`. A compressed file is refused with `DOWNLOAD_FAILED` when its signed original size is above the client's `MaxDecompressedSize` option, which defaults to 1 GiB:

```csharp
var client = new CapsaraClient("https://capsara-env-api-url.com", new CapsaraClientOptions
{
    MaxDecompressedSize = 4L * 1024 * 1024 * 1024 // accept files of up to 4 GiB after decompression
});
```

## Delegation

Capsara supports delegation for scenarios where a system acts on behalf of a party. For example, an agency management system (AMS) might process capsas on behalf of the agencies it serves. When a capsa is sent to a delegated recipient, the delegate receives its own copy of the master key, wrapped to its key bundle. If the recipient also has a public key registered in the system, they receive their own encrypted copy as well. Otherwise, only the delegate can decrypt on their behalf.

If you're a delegate, the flow is identical to receiving. To see which party a capsa belongs to, find your own entry in the capsa's keychain: its `ActingFor` property lists the party IDs you act for on that capsa. This lets you route the data to the correct recipient in your system.

```csharp
using System.Linq;

// Authenticate as the delegate (e.g., an AMS)
var client = new CapsaraClient("https://capsara-env-api-url.com");
var auth = await client.LoginAsync(new AuthCredentials("party_...", "..."));
client.SetPrivateKey(LoadPrivateKeyFromSecureStorage());
var myPartyId = auth.Party.Id;

// List capsas (includes capsas for all parties you represent)
var response = await client.ListCapsasAsync();

foreach (var summary in response.Capsas)
{
    using (var capsa = await client.GetDecryptedCapsaAsync(summary.Id))
    {
        // Check who this capsa is for
        var myEntry = capsa.Keychain.Keys.FirstOrDefault(entry => entry.Party == myPartyId);
        var agencyId = myEntry?.ActingFor?.FirstOrDefault();
        if (agencyId != null)
        {
            Console.WriteLine($"Capsa {summary.Id} is for agency {agencyId}");
            RouteToAgency(agencyId, capsa);
        }

        // Download and process files
        foreach (var file in capsa.Files)
        {
            var result = await client.DownloadFileAsync(summary.Id, file.FileId);
            ProcessFile(agencyId, result.SafeFilename, result.Data);
        }
    }
}
```

## Error Handling

Every SDK error is a `CapsaraException` (namespace `Capsara.SDK.Exceptions`). The subclasses `CapsaraAuthException`, `CapsaraCapsaException`, `CapsaraAuditException` and `CapsaraAccountException` tell you which area failed.

```csharp
using Capsara.SDK.Exceptions;

try
{
    using (var capsa = await client.GetDecryptedCapsaAsync("capsa_abc-123"))
    {
        Console.WriteLine($"Subject: {capsa.Subject}");
    }
}
catch (CapsaraAuthException ex)
{
    Console.Error.WriteLine($"Auth error: {ex.Message} ({ex.Code})");
}
catch (CapsaraCapsaException ex)
{
    Console.Error.WriteLine($"Capsa error: {ex.Message} ({ex.Code})");
}
catch (CapsaraException ex)
{
    Console.Error.WriteLine($"Error: {ex.Message} ({ex.Code})");
}
```

Every `CapsaraException` exposes:

- `Code`: the API error code exactly as the server sent it (e.g. `ENVELOPE_NOT_FOUND`, `RATE_LIMIT_EXCEEDED`), or an SDK code for client-side failures. A response without a usable error body gets `HTTP_<status>`.
- `StatusCode`: the HTTP status (0 for client-side failures).
- `Details`: the server's details as sent (a `JsonElement`), when provided.
- `RetryAfter`: seconds to wait on 429/503, when provided.
- `RequestId`: the server request ID, when provided.

Expired and deleted capsas fail with `CapsaraCapsaException` status 410 and code `ENVELOPE_EXPIRED` or `ENVELOPE_DELETED`. Signature problems fail before decryption with `SIGNATURE_KEY_MISSING`, `FINGERPRINT_MISMATCH` or `SIGNATURE_VERIFICATION_FAILED`. A capsa encrypted to a key you have not configured fails with `PRIVATE_KEY_NOT_AVAILABLE`.

## Encryption

Every capsa is protected by its own AES-256-GCM key (the "master key"), generated in the SDK at send time. Files, filenames, and the subject, body and structured data are each encrypted with the master key under a fresh random IV, so any change to the ciphertext is detected on decryption. Files are gzip-compressed before encryption by default. The master key is then wrapped for the sender, the recipient and each of the recipient's delegates under the CAPSARA-PQ1 suite: a hybrid key exchange that combines ML-KEM-1024 with ECDH P-384 produces a key that only the holder of the matching private key bundle can derive, and the master key is encrypted under it with AES-256-GCM, bound to the capsa ID, the party and the fingerprint of the party's key bundle. Both parts of the exchange would have to be broken to recover the master key. The sender signs the capsa twice, with ML-DSA-87 and with ECDSA P-384, over a canonical string that binds the capsa ID, the format version, the total size, the suite, the sender's party ID, the fingerprint of the sender's key bundle, a commitment to the master key, every encrypted file with its hash, IVs and other signed members, the encrypted subject, body and structured data, and every keychain entry. The server checks both signatures at upload. On receive, the SDK checks the sender's public key bundle against the sender's keychain fingerprint, rebuilds the canonical string from the capsa it received, and verifies both signatures before decrypting anything; if either one fails, the capsa is refused, so a signature cannot be moved to another capsa or key. A downloaded file is matched against its signed SHA-256 hash before it is decrypted. Key fingerprints are lowercase hex SHA-256 hashes computed over the suite name and the four public keys of a bundle. All encryption, decryption, signing, and verification happen locally in the SDK. Capsara's servers only ever store ciphertext and cannot read your files, your metadata, or your keys.

## Private Key Security

Your private key bundle is the sole point of access to every capsa encrypted for you. Capsara uses zero-knowledge encryption: your private key bundle never leaves your environment, is never transmitted to Capsara's servers, and is never stored by Capsara. There is no recovery mechanism, no master backdoor, and no support override. If your private key bundle is lost, every capsa encrypted for your party becomes permanently inaccessible. No one (not Capsara, not the sender, not an administrator) can recover your data without your private key bundle.

You are fully responsible for your private key bundle's lifecycle: generation, secure storage, and backup. The private key bundle is plaintext JSON text; the SDK does not encrypt it, so protecting it is your application's job. Store it in a cloud key vault (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault), a hardware security module, or at minimum an encrypted secrets manager. Never store it in source code, configuration files, or logs. Back it up to a secondary secure location so that a single infrastructure failure does not result in permanent data loss.

The SDK provides a `RotateKeyAsync()` method that generates a new key bundle and registers its public key bundle with Capsara. Rotation replaces the whole bundle: every key in it is new, and it returns a `KeyRotationResult` with `KeyBundle`, the new key bundle, and `ServerInfo`, the server's record of it. New capsas sent to you will be encrypted to your new key bundle. However, capsas are immutable once created and their keychain and encrypted contents never change: a capsa you already received is never re-wrapped to a new key, and there is no rekey. Existing capsas remain accessible only with the private key bundle that was active when they were created, so keep every earlier private key bundle for as long as you need the capsas encrypted under them. A lost private key bundle makes those capsas unreadable.

```csharp
var rotation = await client.RotateKeyAsync(new RotateKeyOptions
{
    // Store the new private key bundle before it is registered
    OnKeyBundleGenerated = async generated =>
    {
        await StorePrivateKeyInSecureStorageAsync(generated.PrivateKeyBundle);
    }
});
Console.WriteLine($"Now using key {rotation.ServerInfo.KeyFingerprint}");
```

Set `RotateKeyOptions.OnKeyBundleGenerated` (namespace `Capsara.SDK.Models`) to store the new key bundle before it is registered, so a lost response cannot lose the key; if the callback throws, nothing is registered. After a successful rotation the client uses the new private key bundle and keeps the previous one for decrypting older capsas. After a restart, give the client your earlier private key bundles with `AddPreviousPrivateKey()` or `CapsaraClientOptions.PreviousPrivateKeys`. The SDK picks the private key bundle whose fingerprint matches your keychain entry; if none matches it throws `CapsaraCapsaException` with code `PRIVATE_KEY_NOT_AVAILABLE`.

## API Reference

| Method | Description |
|--------|-------------|
| `CapsaraClient.GenerateKeyBundle()` | Generate a CAPSARA-PQ1 key bundle (static; `GenerateKeyBundleAsync()` runs it off the calling thread) |
| `LoginAsync(credentials)` | Authenticate with party ID and password |
| `LogoutAsync()` | Clear local tokens and cached data, then revoke the session on the server (throws if the server rejects it) |
| `IsAuthenticated` | Whether the client has an access token |
| `SetPrivateKey(privateKey)` | Set the private key bundle (its JSON text) for signing and decryption |
| `AddPreviousPrivateKey(privateKey)` | Keep an earlier private key bundle for older capsas |
| `CreateCapsaBuilderAsync()` | Create a `CapsaBuilder` pre-loaded with server limits |
| `SendCapsasAsync(builders)` | Encrypt and send one or more capsas; each created capsa reports its `RecipientKeyFingerprints` |
| `GetDecryptedCapsaAsync(capsaId)` | Fetch, verify and decrypt a capsa; the result carries `CreatorKeyFingerprint` |
| `GetCapsaAsync(capsaId)` | Fetch a capsa without decryption |
| `ListCapsasAsync(filters?)` | List capsas with optional filters |
| `DeleteCapsaAsync(capsaId)` | Soft-delete a capsa |
| `DownloadFileAsync(capsaId, fileId)` | Download and decrypt a file |
| `GetAuditEntriesAsync(capsaId, filters?)` | Get audit trail entries |
| `CreateAuditEntryAsync(capsaId, entry)` | Add an audit entry (`log` or `processed`) |
| `GetCurrentPublicKeyAsync()` | Get your current registered public key bundle |
| `AddPublicKeyAsync(bundle, fingerprint, reason?)` | Register a public key bundle, replacing the current one |
| `RotateKeyAsync(options?)` | Generate and register a new key bundle (`OnKeyBundleGenerated` receives it before it is registered), then switch to it; returns `KeyBundle` and `ServerInfo`, and keeps the old private key bundle as a previous key |
| `GetKeyHistoryAsync()` | Get the fingerprints and rotation dates of previous keys (current key excluded) |
| `GetLimitsAsync()` | Get server-enforced limits |
| `ClearCache()` | Clear cached master keys |
| `Dispose()` | Release resources (`IDisposable`) |

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
