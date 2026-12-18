using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Internal.Crypto;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// End-to-end CapsaraClient tests over a stubbed transport: token refresh, master key caching, key bundles and key rotation.
    /// </summary>
    [Collection("SharedKeys")]
    public class CapsaraClientTests
    {
        private const string BaseUrl = "https://api.test.com";
        private const string BlobUrl = "https://blob.test.com/container/file.bin?sig=abc";

        private readonly TestKey _creatorKey;
        private readonly TestKey _recipientKey;
        private readonly string _creatorId;
        private readonly string _recipientId;

        public CapsaraClientTests(SharedKeyFixture fixture)
        {
            _creatorKey = fixture.PrimaryKey;
            _recipientKey = fixture.SecondaryKey;
            _creatorId = TestHelpers.GeneratePartyId();
            _recipientId = TestHelpers.GeneratePartyId();
        }

        #region Token Refresh

        [Fact]
        public async Task ExpiredToken_IsRefreshedOnceAndRequestRetried()
        {
            const string rejectedPath = "/api/capsas/";
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: rejectedPath);
            using var client = await server.CreateLoggedInClientAsync();

            using var decrypted = await client.GetCapsaAsync(server.CapsaId);

            decrypted.Should().NotBeNull();
            server.Transport.Count("/api/auth/refresh").Should().Be(1);
            server.Transport.Requests
                .Where(r => r.Path.StartsWith(rejectedPath, StringComparison.Ordinal))
                .Select(r => r.BearerToken)
                .Should().Equal("old-token", "new-token");
        }

        [Fact]
        public async Task ExpiredToken_RefreshRejected_SurfacesRefreshError()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/capsas/", refreshSucceeds: false);
            using var client = await server.CreateLoggedInClientAsync();

            Func<Task> act = () => client.GetCapsaRawAsync(server.CapsaId);

            var thrown = await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraAuthException>();
            thrown.Which.Code.Should().Be("INVALID_REFRESH_TOKEN");
            server.Transport.Count("/api/auth/refresh").Should().Be(1);
            server.Transport.Count("/api/capsas/").Should().Be(1);
        }

        [Fact]
        public async Task Logout_Unauthorized_RefreshesOnceAndRetriesWithNewPair()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/auth/logout");
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.LogoutAsync();

            result.Should().BeTrue();
            client.IsAuthenticated.Should().BeFalse();
            server.Transport.Count("/api/auth/refresh").Should().Be(1);
            server.Transport.Requests
                .Where(r => r.Path == "/api/auth/logout")
                .Select(r => r.BearerToken)
                .Should().Equal("old-token", "new-token");
        }

        [Fact]
        public async Task Dispose_LoggedIn_LogsOutAndClearsTokens()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var client = await server.CreateLoggedInClientAsync();

            client.Dispose();

            client.IsAuthenticated.Should().BeFalse();
            var logout = server.Transport.Requests.Single(r => r.Path == "/api/auth/logout");
            logout.BearerToken.Should().Be("old-token");
            Encoding.UTF8.GetString(logout.Body!).Should().Contain("refresh-1");
        }

        [Fact]
        public async Task Dispose_LogoutFails_DoesNotThrowAndClearsTokens()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/auth/logout", refreshSucceeds: false);
            var client = await server.CreateLoggedInClientAsync();

            Action act = () => client.Dispose();

            act.Should().NotThrow();
            client.IsAuthenticated.Should().BeFalse();
            server.Transport.Count("/api/auth/logout").Should().Be(1);
        }

        [Fact]
        public async Task Dispose_OnThreadWithBlockingSyncContext_CompletesLogout()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var client = await server.CreateLoggedInClientAsync();
            var previous = System.Threading.SynchronizationContext.Current;
            System.Threading.SynchronizationContext.SetSynchronizationContext(new NeverRunSynchronizationContext());
            try
            {
                client.Dispose();
            }
            finally
            {
                System.Threading.SynchronizationContext.SetSynchronizationContext(previous);
            }

            server.Transport.Count("/api/auth/logout").Should().Be(1);
        }

        private sealed class NeverRunSynchronizationContext : System.Threading.SynchronizationContext
        {
            public override void Post(System.Threading.SendOrPostCallback d, object? state)
            {
            }
        }

        [Fact]
        public async Task BlobDownload_IsNotSentWithBearerToken()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            await client.DownloadFileAsync(server.CapsaId, server.FileId);

            var blob = server.Transport.Requests.Single(r => r.Uri!.Host == "blob.test.com");
            blob.BearerToken.Should().BeNull();
        }

        #endregion

        #region Keychain Entry

        [Fact]
        public async Task GetDecryptedCapsa_LoggedIn_UsesOwnEntryNotFirst()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, fullKeychainRecipientFirst: true);
            using var client = await server.CreateLoggedInClientAsync();

            using var decrypted = await client.GetCapsaAsync(server.CapsaId);

            decrypted.GetMasterKey().Length.Should().Be(32);
        }

        #endregion

        #region Master Key Caching

        [Fact]
        public async Task DownloadFile_AfterDecryptedCapsaDisposed_StillDecrypts()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            using (await client.GetCapsaAsync(server.CapsaId))
            {
            }

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
            // The download carries the ID of the file asked for
            result.FileId.Should().Be(server.FileId);
            server.Transport.Requests.Count(r => r.Path == "/api/capsas/" + server.CapsaId).Should().Be(1, "the download should use the cached key");
        }

        [Fact]
        public async Task ClearCache_DoesNotZeroDecryptedCapsaMasterKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            using var decrypted = await client.GetCapsaAsync(server.CapsaId);
            var before = (byte[])decrypted.GetMasterKey().Clone();

            client.ClearCache();

            decrypted.GetMasterKey().Should().Equal(before);
            decrypted.GetMasterKey().Should().Contain(b => b != 0);
        }

        [Fact]
        public async Task GetDecryptedCapsa_Twice_EachGetsOwnMasterKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            var first = await client.GetCapsaAsync(server.CapsaId);
            using var second = await client.GetCapsaAsync(server.CapsaId);

            ReferenceEquals(first.GetMasterKey(), second.GetMasterKey()).Should().BeFalse();
            first.Dispose();
            second.GetMasterKey().Should().Contain(b => b != 0);
            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);
            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
        }

        [Fact]
        public async Task DownloadFile_UnknownFile_ThrowsAndCacheStillServesOtherFiles()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, "file_missing.enc");

            var notFound = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            notFound.Code.Should().Be("FILE_NOT_FOUND");
            notFound.StatusCode.Should().Be(0);
            notFound.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            notFound.Details!.Value.GetProperty("fileId").GetString().Should().Be("file_missing.enc");
            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);
            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
            server.Transport.Requests.Count(r => r.Path == "/api/capsas/" + server.CapsaId).Should().Be(1);
        }

        [Fact]
        public async Task DownloadFile_Repeated_UsesFreshCopyOfCachedKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            var first = await client.DownloadFileAsync(server.CapsaId, server.FileId);
            var second = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            Encoding.UTF8.GetString(first.Data).Should().Be(FakeServer.FileText);
            Encoding.UTF8.GetString(second.Data).Should().Be(FakeServer.FileText);
            server.Transport.Requests.Count(r => r.Path == "/api/capsas/" + server.CapsaId).Should().Be(1);
        }

        #endregion

        #region Key Rotation

        [Fact]
        public async Task RotateKey_Success_MakesTheNewBundleCurrentAndKeepsTheOldOneUsableAndClearsCache()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            using (await client.GetCapsaAsync(server.CapsaId))
            {
            }

            var rotation = await client.RotateKeyAsync();

            rotation.KeyBundle.PublicKeyFingerprint.Should().NotBe(_creatorKey.Fingerprint);
            rotation.ServerInfo.Should().NotBeNull();
            // The capsa is wrapped to the earlier bundle: it still opens, from a fresh request
            using var afterRotation = await client.GetCapsaAsync(server.CapsaId);
            afterRotation.Id.Should().Be(server.CapsaId);
            afterRotation.CreatorKeyFingerprint.Should().Be(_creatorKey.Fingerprint);
            server.Transport.Requests.Count(r => r.Path == "/api/capsas/" + server.CapsaId).Should().Be(2, "rotation clears cached master keys");

            // The new bundle is current: a capsa built now is signed with it
            var builder = await client.CreateCapsaBuilderAsync();
            builder.AddRecipient(_recipientId);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.WithSubject("after rotation");
            var built = await builder.BuildAsync(new[]
            {
                new TestKey(rotation.KeyBundle).ForParty(_creatorId),
                _recipientKey.ForParty(_recipientId)
            });
            using var opened = TestHelpers.DecryptFor(built, _creatorId, rotation.KeyBundle, _creatorId, rotation.KeyBundle);
            opened.Subject.Should().Be("after rotation");
            opened.CreatorKeyFingerprint.Should().Be(rotation.KeyBundle.PublicKeyFingerprint);
        }

        [Fact]
        public async Task RotateKey_RegistersTheNewBundleAsAnObjectBeforeItIsCurrent()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            string? seenByCallback = null;

            var rotation = await client.RotateKeyAsync(new Capsara.SDK.Models.RotateKeyOptions
            {
                Reason = "scheduled",
                OnKeyBundleGenerated = keyBundle =>
                {
                    seenByCallback = keyBundle.PublicKeyFingerprint;
                    server.Transport.Requests.Should().NotContain(r => r.Path == "/api/account/key" && r.Method == HttpMethod.Post);
                    return Task.CompletedTask;
                }
            });

            seenByCallback.Should().Be(rotation.KeyBundle.PublicKeyFingerprint);
            var post = server.Transport.Requests.Single(r => r.Path == "/api/account/key" && r.Method == HttpMethod.Post);
            using var body = System.Text.Json.JsonDocument.Parse(post.Body!);
            body.RootElement.GetProperty("publicKeyBundle").ValueKind.Should().Be(System.Text.Json.JsonValueKind.Object);
            body.RootElement.GetProperty("publicKeyFingerprint").GetString().Should().Be(rotation.KeyBundle.PublicKeyFingerprint);
            body.RootElement.GetProperty("reason").GetString().Should().Be("scheduled");
            body.RootElement.TryGetProperty("publicKey", out _).Should().BeFalse();
        }

        [Fact]
        public async Task RotateKey_RegistrationFails_KeepsCurrentKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, accountKeyStatus: HttpStatusCode.InternalServerError);
            using var client = await server.CreateLoggedInClientAsync();
            GeneratedKeyBundle? handed = null;

            Func<Task> act = () => client.RotateKeyAsync(new Capsara.SDK.Models.RotateKeyOptions
            {
                OnKeyBundleGenerated = keyBundle =>
                {
                    handed = keyBundle;
                    return Task.CompletedTask;
                }
            });

            await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>();
            handed.Should().NotBeNull();
            var builder = await client.CreateCapsaBuilderAsync();
            builder.AddRecipient(_recipientId);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.WithSubject("no rotation");
            var built = await builder.BuildAsync(new[] { _creatorKey.ForParty(_creatorId), _recipientKey.ForParty(_recipientId) });
            using var opened = TestHelpers.DecryptFor(built, _creatorId, _creatorKey, _creatorId, _creatorKey);
            opened.CreatorKeyFingerprint.Should().Be(_creatorKey.Fingerprint, "the current key is the one before the failed rotation");
        }

        [Fact]
        public async Task AddPreviousPrivateKey_OpensACapsaWrappedToAnEarlierBundle()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var current = TestKeys.Generate();
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(current.PrivateKeyBundle);

            Func<Task> withoutEarlier = () => client.GetCapsaAsync(server.CapsaId);
            await withoutEarlier.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>();
            client.AddPreviousPrivateKey(_creatorKey.PrivateKeyBundle);

            using var opened = await client.GetCapsaAsync(server.CapsaId);
            opened.Id.Should().Be(server.CapsaId);
        }

        [Fact]
        public async Task PreviousPrivateKeysOption_OpensACapsaWrappedToAnEarlierBundle()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var options = server.Options();
            options.PreviousPrivateKeys = new[] { _creatorKey.PrivateKeyBundle };
            using var client = new CapsaraClient(BaseUrl, options);
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(TestKeys.Generate().PrivateKeyBundle);

            using var opened = await client.GetCapsaAsync(server.CapsaId);

            opened.Id.Should().Be(server.CapsaId);
        }

        #endregion

        #region Key bundles

        [Theory]
        [InlineData(TestHelpers.NotAPrivateKeyBundle)]
        [InlineData(TestHelpers.PemShapedPrivateKey)]
        [InlineData("")]
        public void PrivateKeySetters_RefuseWhatIsNotAPrivateKeyBundleAtOnce(string text)
        {
            using var client = new CapsaraClient(BaseUrl);

            foreach (var act in new Action[] { () => client.SetPrivateKey(text), () => client.AddPreviousPrivateKey(text) })
            {
                var ex = act.Should().Throw<Capsara.SDK.Exceptions.CapsaraException>().Which;
                ex.Code.Should().Be("INVALID_PRIVATE_KEY");
                ex.StatusCode.Should().Be(0);
            }
        }

        [Theory]
        [InlineData(TestHelpers.NotAPrivateKeyBundle)]
        [InlineData(TestHelpers.PemShapedPrivateKey)]
        public void PreviousPrivateKeysOption_RefusesWhatIsNotAPrivateKeyBundleWhenTheClientIsCreated(string text)
        {
            Action act = () => new CapsaraClient(BaseUrl, new CapsaraClientOptions { PreviousPrivateKeys = new[] { text } }).Dispose();

            act.Should().Throw<Capsara.SDK.Exceptions.CapsaraException>().Which.Code.Should().Be("INVALID_PRIVATE_KEY");
        }

        [Fact]
        public void PrivateKeySetters_AcceptAGeneratedPrivateKeyBundle()
        {
            using var client = new CapsaraClient(BaseUrl);

            Action act = () =>
            {
                client.SetPrivateKey(_creatorKey.PrivateKeyBundle);
                client.AddPreviousPrivateKey(_recipientKey.PrivateKeyBundle);
            };

            act.Should().NotThrow();
        }

        [Fact]
        public void GenerateKeyBundle_ReturnsAUsableBundleWithItsFingerprint()
        {
            var first = CapsaraClient.GenerateKeyBundle();
            var second = CapsaraClient.GenerateKeyBundle();

            first.Suite.Should().Be("CAPSARA-PQ1");
            first.PublicKeyFingerprint.Should().MatchRegex("^[0-9a-f]{64}$");
            first.PublicKeyFingerprint.Should().Be(first.PublicKeyBundle.Fingerprint());
            first.PrivateKeyBundle.Should().NotBeNullOrEmpty();
            first.PrivateKeyBundle.Should().NotContain("-----BEGIN");
            second.PublicKeyFingerprint.Should().NotBe(first.PublicKeyFingerprint);
            using var client = new CapsaraClient(BaseUrl);
            client.Invoking(c => c.SetPrivateKey(first.PrivateKeyBundle)).Should().NotThrow();
        }

        [Fact]
        public async Task GenerateKeyBundleAsync_ReturnsAUsableBundleWithItsFingerprint()
        {
            var bundle = await CapsaraClient.GenerateKeyBundleAsync();

            bundle.PublicKeyFingerprint.Should().Be(bundle.PublicKeyBundle.Fingerprint());
            using var client = new CapsaraClient(BaseUrl);
            client.Invoking(c => c.SetPrivateKey(bundle.PrivateKeyBundle)).Should().NotThrow();
        }

        [Fact]
        public async Task AddPublicKeyAsync_SendsTheBundleObjectAndFingerprintAndReturnsTheServersAnswer()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            var bundle = TestKeys.Tertiary;

            var info = await client.AddPublicKeyAsync(bundle.PublicKeyBundle, bundle.Fingerprint, "new device");

            var post = server.Transport.Requests.Single(r => r.Path == "/api/account/key" && r.Method == HttpMethod.Post);
            using var body = System.Text.Json.JsonDocument.Parse(post.Body!);
            body.RootElement.GetProperty("publicKeyBundle").GetProperty("mlKem1024PublicKey").GetString()
                .Should().Be(bundle.PublicKeyBundle.MlKem1024PublicKey);
            body.RootElement.GetProperty("publicKeyFingerprint").GetString().Should().Be(bundle.Fingerprint);
            body.RootElement.GetProperty("reason").GetString().Should().Be("new device");
            info.PublicKeyBundle.Should().NotBeNull();
            info.IsActive.Should().BeTrue();
        }

        #endregion

        #region Receive end to end

        [Fact]
        public async Task GetDecryptedCapsa_DecryptsAndStatesTheCreatorsKeyFingerprint()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            using var decrypted = await client.GetCapsaAsync(server.CapsaId);

            decrypted.Id.Should().Be(server.CapsaId);
            decrypted.Creator.Should().Be(_creatorId);
            decrypted.Subject.Should().Be("Test subject");
            decrypted.Body.Should().Be("Test body");
            decrypted.CreatorKeyFingerprint.Should().Be(_creatorKey.Fingerprint);
            decrypted.Suite.Should().Be("CAPSARA-PQ1");
            decrypted.Files.Should().ContainSingle();
        }

        [Fact]
        public async Task GetDecryptedCapsa_ResponseForAnotherCapsaId_IsSignatureVerificationFailed()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            const string otherId = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(path == "/api/capsas/" + otherId
                ? StubHttpHandler.Json(HttpStatusCode.OK, server.CapsaJson)
                : null);

            Func<Task> act = () => client.GetCapsaAsync(otherId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("SIGNATURE_VERIFICATION_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(otherId);
        }

        #endregion

        #region Download end to end

        [Fact]
        public async Task DownloadFile_VerifiesAndDecryptsTheFile()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
            result.Filename.Should().Be("report.txt");
        }

        [Fact]
        public async Task DownloadFile_BlobWithOneChangedByte_IsFileHashMismatch()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            var tampered = (byte[])server.EncryptedFile.Clone();
            tampered[tampered.Length / 2] ^= 0x01;
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(
                r.Uri!.Host == "blob.test.com" ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(tampered) } : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("FILE_HASH_MISMATCH");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            ex.Details!.Value.GetProperty("fileId").GetString().Should().Be(server.FileId);
        }

        [Fact]
        public async Task DownloadFile_BlobOfTheWrongContent_IsFileHashMismatch()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(
                r.Uri!.Host == "blob.test.com" ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[64]) } : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which.Code.Should().Be("FILE_HASH_MISMATCH");
        }

        [Fact]
        public async Task DownloadFile_CompressedFileWithinMaxDecompressedSize_IsDecompressed()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, compressibleFileSize: 20_000);
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            result.Data.Length.Should().Be(20_000);
            result.Data.Should().OnlyContain(b => b == 7);
        }

        [Fact]
        public async Task DownloadFile_CompressedFileOverMaxDecompressedSize_IsDownloadFailed()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, compressibleFileSize: 20_000);
            var options = server.Options();
            options.MaxDecompressedSize = 1_000;
            using var client = new CapsaraClient(BaseUrl, options);
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(_creatorKey.PrivateKeyBundle);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("DOWNLOAD_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            ex.Details!.Value.GetProperty("fileId").GetString().Should().Be(server.FileId);
        }

        #endregion

        #region Send end to end

        [Fact]
        public async Task SendCapsas_UploadsAndReturnsTheKeyFingerprintsTheCapsaWasBuiltFor()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(
                path == "/api/party/keys"
                    ? StubHttpHandler.Json(HttpStatusCode.OK, TestHelpers.ToJson(new
                    {
                        parties = new[] { _creatorKey.ForParty(_creatorId), _recipientKey.ForParty(_recipientId) }
                    }))
                    : path == "/api/capsas" && r.Method == HttpMethod.Post
                        ? StubHttpHandler.Json(HttpStatusCode.Created, "{\"success\":true,\"batchId\":\"batch_1\",\"successful\":1,\"failed\":0,\"created\":[{\"index\":0,\"packageId\":\"capsa_sent\",\"createdAt\":\"2026-01-01T00:00:00.000Z\"}]}")
                        : null);
            var builder = await client.CreateCapsaBuilderAsync();
            builder.AddRecipient(_recipientId);
            builder.WithExpiration(DateTimeOffset.UtcNow.AddDays(1));
            builder.WithSubject("sent");

            var result = await client.SendCapsasAsync(new[] { builder });

            result.BatchId.Should().Be("batch_1");
            result.Successful.Should().Be(1);
            result.Failed.Should().Be(0);
            var created = result.Created.Should().ContainSingle().Which;
            created.PackageId.Should().Be("capsa_sent");
            created.RecipientKeyFingerprints.Select(f => (f.Party, f.Fingerprint)).Should().BeEquivalentTo(new[]
            {
                (_creatorId, _creatorKey.Fingerprint),
                (_recipientId, _recipientKey.Fingerprint)
            });
            server.Transport.Requests.Should().Contain(r => r.Path == "/api/capsas" && r.Method == HttpMethod.Post);
        }

        #endregion

        #region Base URL

        [Fact]
        public async Task BaseUrlWithPathPrefix_IsKeptOnEveryApiCall()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, basePath: "/v1");
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);
            await client.GetLimitsAsync();

            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
            var apiPaths = server.Transport.Requests.Where(r => r.Uri!.Host == "api.test.com").Select(r => r.Path).ToArray();
            apiPaths.Should().Contain(new[] { "/v1/api/auth/login", "/v1/api/capsas/" + server.CapsaId, "/v1/api/limits" });
            apiPaths.Should().OnlyContain(p => p.StartsWith("/v1/api/", StringComparison.Ordinal));
        }

        [Fact]
        public async Task BaseUrlWithPrefixAndTrailingSlash_IsKept()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null, basePath: "/v1");
            using var client = new CapsaraClient(BaseUrl + "/v1/", server.Options());

            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            server.Transport.Requests.Single().Path.Should().Be("/v1/api/auth/login");
        }

        [Fact]
        public async Task BaseUrlWithoutPrefix_CallsRootApiPaths()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

            using (await client.GetCapsaAsync(server.CapsaId))
            {
            }

            server.Transport.Requests.Select(r => r.Path).Should().Equal("/api/auth/login", "/api/capsas/" + server.CapsaId);
        }

        #endregion

        #region Concurrent gets

        [Fact]
        public async Task ConcurrentGets_OfSameCapsa_SendOneRequestAndEachOwnsItsKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/capsas/" + server.CapsaId)
                {
                    await gate.Task.ConfigureAwait(false);
                }

                return null;
            };

            var first = client.GetCapsaAsync(server.CapsaId);
            var second = client.GetCapsaAsync(server.CapsaId);
            var third = client.GetCapsaAsync(server.CapsaId);
            gate.SetResult(true);
            var results = await Task.WhenAll(first, second, third);

            server.Transport.Count("/api/capsas/").Should().Be(1);
            results.Select(r => r.GetMasterKey()).Distinct().Should().HaveCount(3, "each caller owns its own key buffer");
            results[0].Dispose();
            results[1].Dispose();
            results[2].GetMasterKey().Should().Contain(b => b != 0);
            results[2].Dispose();
        }

        [Fact]
        public async Task ConcurrentGets_Failure_IsSharedAndNextGetRetries()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var fail = true;
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/capsas/" + server.CapsaId && fail)
                {
                    await gate.Task.ConfigureAwait(false);
                    return StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{\"error\":{\"code\":\"BUSY\",\"message\":\"busy\"}}");
                }

                return null;
            };

            var first = client.GetCapsaAsync(server.CapsaId);
            var second = client.GetCapsaAsync(server.CapsaId);
            gate.SetResult(true);

            var errors = await Task.WhenAll(CatchAsync(first), CatchAsync(second));
            errors.Should().OnlyContain(e => e is Capsara.SDK.Exceptions.CapsaraCapsaException && ((Capsara.SDK.Exceptions.CapsaraException)e).Code == "BUSY");
            var countAfterFailure = server.Transport.Count("/api/capsas/");

            fail = false;
            using var ok = await client.GetCapsaAsync(server.CapsaId);
            server.Transport.Count("/api/capsas/").Should().Be(countAfterFailure + 1);
        }

        [Fact]
        public async Task ConcurrentGets_CancelledWaiter_DoesNotAffectOthers()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/capsas/" + server.CapsaId)
                {
                    await gate.Task.ConfigureAwait(false);
                }

                return null;
            };
            using var cts = new System.Threading.CancellationTokenSource();

            var cancelled = client.GetCapsaAsync(server.CapsaId, cts.Token);
            var kept = client.GetCapsaAsync(server.CapsaId);
            cts.Cancel();
            Func<Task> act = () => cancelled;
            await act.Should().ThrowAsync<OperationCanceledException>();
            gate.SetResult(true);

            using var result = await kept;
            result.GetMasterKey().Should().Contain(b => b != 0);
            server.Transport.Count("/api/capsas/").Should().Be(1);
        }

        [Fact]
        public async Task GetCapsa_InFlightWhenTheCacheIsCleared_DoesNotPutTheKeyBack()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/capsas/" + server.CapsaId && !gate.Task.IsCompleted)
                {
                    await gate.Task.ConfigureAwait(false);
                }

                return null;
            };

            var pending = client.GetCapsaAsync(server.CapsaId);
            client.ClearCache();
            gate.SetResult(true);
            using var decrypted = await pending;
            decrypted.GetMasterKey().Should().Contain(b => b != 0);

            await client.DownloadFileAsync(server.CapsaId, server.FileId);

            server.Transport.Requests.Count(r => r.Path == "/api/capsas/" + server.CapsaId)
                .Should().Be(2, "the key fetched across the clear was not cached, so the download fetched the capsa again");
        }

#if NET6_0_OR_GREATER
        [Fact]
        public async Task GetCapsa_WithALongLivedToken_LeavesNoRegistrationOnIt()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/capsas/" + server.CapsaId)
                {
                    await gate.Task.ConfigureAwait(false);
                }

                return null;
            };
            using var appLifetime = new System.Threading.CancellationTokenSource();

            var pending = client.GetCapsaAsync(server.CapsaId, appLifetime.Token);
            gate.SetResult(true);
            using var decrypted = await pending;

            HasRegistrations(appLifetime).Should().BeFalse("a finished call leaves nothing registered on the caller's token");
        }

        /// <summary>Whether any callback is still registered on the source's token.</summary>
        private static bool HasRegistrations(System.Threading.CancellationTokenSource source)
        {
            const System.Reflection.BindingFlags Fields = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic;
            var registrations = typeof(System.Threading.CancellationTokenSource).GetField("_registrations", Fields)
                ?? throw new InvalidOperationException("CancellationTokenSource has no _registrations field on this runtime");
            var value = registrations.GetValue(source);
            if (value == null)
            {
                return false;
            }

            var callbacks = value.GetType().GetField("Callbacks", Fields)
                ?? throw new InvalidOperationException("Registrations has no Callbacks field on this runtime");
            return callbacks.GetValue(value) != null;
        }
#endif

        private static async Task<Exception?> CatchAsync(Task task)
        {
            try
            {
                await task.ConfigureAwait(false);
                return null;
            }
            catch (Exception ex)
            {
                return ex;
            }
        }

        #endregion

        #region Download failures

        [Fact]
        public async Task DownloadFile_BlobForbidden_ThrowsDownloadFailedWithStatusInOriginalError()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(
                r.Uri!.Host == "blob.test.com" ? new HttpResponseMessage(HttpStatusCode.Forbidden) : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            AssertDownloadFailed(ex, server, "Request failed with status code 403");
        }

        [Fact]
        public async Task DownloadFile_BlobConnectionFails_ThrowsDownloadFailed()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions
            {
                Transport = server.Transport,
                Retry = FakeServer.NoRetry
            });
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(_creatorKey.PrivateKeyBundle);
            server.Override = (r, path) => r.Uri!.Host == "blob.test.com"
                ? throw new HttpRequestException("reset", new System.IO.IOException("forcibly closed", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionReset)))
                : Task.FromResult<HttpResponseMessage?>(null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            AssertDownloadFailed(ex, server, "reset");
        }

        [Fact]
        public async Task DownloadFile_DownloadUrlExpired_KeepsServerCode()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(path.EndsWith("/download", StringComparison.Ordinal)
                ? StubHttpHandler.Json(HttpStatusCode.Gone, "{\"error\":{\"code\":\"FILE_EXPIRED\",\"message\":\"File expired\",\"details\":{\"fileId\":\"f\"}}}")
                : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("FILE_EXPIRED");
            ex.StatusCode.Should().Be(410);
        }

        [Fact]
        public async Task DownloadFile_DownloadUrlUnreachable_ThrowsNetworkErrorOnCapsaType()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions
            {
                Transport = server.Transport,
                Retry = FakeServer.NoRetry
            });
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(_creatorKey.PrivateKeyBundle);
            server.Override = (r, path) => path.EndsWith("/download", StringComparison.Ordinal)
                ? throw new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused))
                : Task.FromResult<HttpResponseMessage?>(null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("originalError").GetString().Should().Be("refused");
        }

        [Theory]
        [InlineData("<html>oops</html>")]
        [InlineData("null")]
        [InlineData("[]")]
        public async Task DownloadFile_DownloadUrlBodyNotAnObject_ThrowsInvalidResponse(string body)
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(path.EndsWith("/download", StringComparison.Ordinal)
                ? StubHttpHandler.Json(HttpStatusCode.OK, body)
                : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            ex.Details!.Value.GetProperty("fileId").GetString().Should().Be(server.FileId);
        }

        [Fact]
        public async Task DownloadFile_DownloadUrlMissing_ThrowsInvalidResponse()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(path.EndsWith("/download", StringComparison.Ordinal)
                ? StubHttpHandler.Json(HttpStatusCode.OK, "{\"fileId\":\"f\"}")
                : null);

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            // A download response with no URL is not what the server sends: INVALID_RESPONSE, before any fetch
            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            ex.Details!.Value.GetProperty("fileId").GetString().Should().Be(server.FileId);
            server.Transport.Requests.Should().NotContain(r => r.Uri!.Host == "blob.test.com");
        }

        private static void AssertDownloadFailed(Capsara.SDK.Exceptions.CapsaraCapsaException ex, FakeServer server, string? originalError)
        {
            ex.Code.Should().Be("DOWNLOAD_FAILED");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("capsaId").GetString().Should().Be(server.CapsaId);
            ex.Details!.Value.GetProperty("fileId").GetString().Should().Be(server.FileId);
            var actual = ex.Details!.Value.GetProperty("originalError").GetString();
            actual.Should().NotBeNullOrEmpty();
            if (originalError != null)
            {
                actual.Should().Be(originalError);
            }
        }

        #endregion

        #region Caller preconditions

        [Fact]
        public async Task GetDecryptedCapsa_WithoutPrivateKey_ThrowsMissingPrivateKeyBeforeAnyRequest()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            Func<Task> get = () => client.GetCapsaAsync(server.CapsaId);
            Func<Task> download = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            foreach (var act in new[] { get, download })
            {
                var ex = (await act.Should().ThrowExactlyAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which;
                ex.Code.Should().Be("MISSING_PRIVATE_KEY");
                ex.StatusCode.Should().Be(0);
            }

            server.Transport.Count("/api/capsas/").Should().Be(0);
        }

        [Fact]
        public async Task CreateCapsaBuilder_BeforeLogin_ThrowsNotLoggedInBeforeMissingKey()
        {
            using var client = new CapsaraClient(BaseUrl);

            Func<Task> act = () => client.CreateCapsaBuilderAsync();

            (await act.Should().ThrowExactlyAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("NOT_LOGGED_IN");
        }

        [Fact]
        public async Task CreateCapsaBuilder_LoggedInWithoutKey_ThrowsMissingPrivateKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            Func<Task> act = () => client.CreateCapsaBuilderAsync();

            (await act.Should().ThrowExactlyAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("MISSING_PRIVATE_KEY");
        }

        [Fact]
        public async Task SendCapsas_BeforeLogin_ThrowsNotLoggedIn()
        {
            using var client = new CapsaraClient(BaseUrl);
            var builder = new CapsaBuilder(_creatorId, _creatorKey.PrivateKeyBundle);

            Func<Task> act = () => client.SendCapsasAsync(new[] { builder });

            (await act.Should().ThrowExactlyAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("NOT_LOGGED_IN");
        }

        #endregion

        #region Refresh failures

        [Fact]
        public async Task RefreshUnreachable_DuringGet_ThrowsAuthNetworkError()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/capsas/");
            using var client = new CapsaraClient(BaseUrl, new CapsaraClientOptions
            {
                Transport = server.Transport,
                Retry = FakeServer.NoRetry
            });
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            server.Override = (r, path) => path == "/api/auth/refresh"
                ? throw new HttpRequestException("refused", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused))
                : Task.FromResult<HttpResponseMessage?>(null);

            Func<Task> act = () => client.GetCapsaRawAsync(server.CapsaId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraAuthException>()).Which;
            ex.Code.Should().Be("NETWORK_ERROR");
            ex.StatusCode.Should().Be(0);
            ex.Details!.Value.GetProperty("originalError").GetString().Should().Be("refused");
        }

        [Fact]
        public async Task LogoutDuringRefresh_SurfacesOriginal401OnServiceType()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/capsas/");
            var refreshGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var refreshStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/auth/refresh" && r.Body != null && Encoding.UTF8.GetString(r.Body).Contains("refresh-1") && !refreshStarted.Task.IsCompleted)
                {
                    refreshStarted.SetResult(true);
                    await refreshGate.Task.ConfigureAwait(false);
                }

                return null;
            };

            var get = client.GetCapsaRawAsync(server.CapsaId);
            await refreshStarted.Task;
            var logout = client.LogoutAsync();
            refreshGate.SetResult(true);
            await logout;

            Func<Task> act = () => get;
            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which;
            ex.Code.Should().Be("UNAUTHORIZED");
            ex.StatusCode.Should().Be(401);
        }

        [Fact]
        public async Task LogoutDuringFailingRefresh_SurfacesOriginal401NotRefreshError()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/capsas/", refreshSucceeds: false);
            var refreshGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var refreshStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var client = await server.CreateLoggedInClientAsync();
            server.Override = async (r, path) =>
            {
                if (path == "/api/auth/refresh" && !refreshStarted.Task.IsCompleted)
                {
                    refreshStarted.SetResult(true);
                    await refreshGate.Task.ConfigureAwait(false);
                }

                return null;
            };

            var get = client.GetCapsaRawAsync(server.CapsaId);
            await refreshStarted.Task;
            var logout = client.LogoutAsync();
            refreshGate.SetResult(true);
            await logout;

            Func<Task> act = () => get;
            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which;
            ex.Should().BeOfType<Capsara.SDK.Exceptions.CapsaraCapsaException>();
            ex.Code.Should().Be("UNAUTHORIZED");
            ex.StatusCode.Should().Be(401);
        }

        [Fact]
        public async Task FailingRefreshWithoutLogout_StillSurfacesRefreshError()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: "/api/capsas/", refreshSucceeds: false);
            using var client = await server.CreateLoggedInClientAsync();

            Func<Task> act = () => client.GetCapsaRawAsync(server.CapsaId);

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraAuthException>()).Which;
            ex.Code.Should().Be("INVALID_REFRESH_TOKEN");
        }

        #endregion

        #region Raw capsa, audit, stream download, base URL and earlier keys

        private static string BodyText(RecordedRequest request) => Encoding.UTF8.GetString(request.Body ?? Array.Empty<byte>());

        [Fact]
        public async Task GetCapsaRawAsync_ReturnsTheRecordAsSentWithoutAPrivateKey()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            var raw = await client.GetCapsaRawAsync(server.CapsaId);

            raw.Should().BeOfType<Capsa>();
            raw.Id.Should().Be(server.CapsaId);
            raw.Files.Should().HaveCount(1);
            raw.Status.Should().Be(CapsaStatus.Active);
        }

        [Fact]
        public async Task GetCapsaAsync_WithoutAPrivateKey_IsRefusedWhereTheRawRecordIsNot()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            Func<Task> act = () => client.GetCapsaAsync(server.CapsaId);

            (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("MISSING_PRIVATE_KEY");
        }

        [Fact]
        public async Task GetCapsaRawAsync_SendsOnBehalfOfInTheQuery()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });

            await client.GetCapsaRawAsync(server.CapsaId, OnBehalfOf.Parties("party_a", "party_b"));
            await client.GetCapsaRawAsync(server.CapsaId, OnBehalfOf.All);

            var queries = server.Transport.Requests.Where(r => r.Path == "/api/capsas/" + server.CapsaId).Select(r => r.Uri!.Query).ToArray();
            queries.Should().Equal("?onBehalfOf=party_a&onBehalfOf=party_b", "?onBehalfOfAll=true");
        }

        [Fact]
        public async Task GetCapsaRawAsync_RefusesAMalformedIdAndABadOnBehalfOf_BeforeAnyRequest()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            var before = server.Transport.Requests.Count;

            Func<Task> badId = () => client.GetCapsaRawAsync("not-a-capsa-id");
            Func<Task> badParty = () => client.GetCapsaRawAsync(server.CapsaId, OnBehalfOf.Parties("party a"));
            Func<Task> empty = () => client.GetCapsaRawAsync(server.CapsaId, OnBehalfOf.Parties());

            (await badId.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("VALIDATION_ERROR");
            foreach (var act in new[] { badParty, empty })
            {
                var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which;
                ex.GetType().Should().Be(typeof(Capsara.SDK.Exceptions.CapsaraException));
                ex.Code.Should().Be("INVALID_ON_BEHALF_OF");
                ex.StatusCode.Should().Be(0);
                ex.Details!.Value.GetProperty("reason").GetString().Should().Be("malformed");
            }

            server.Transport.Requests.Count.Should().Be(before);
        }

        [Fact]
        public async Task GetDecryptedCapsaAsync_StillWorksAsAnObsoleteAliasOfGetCapsaAsync()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();

#pragma warning disable CS0618
            using var viaAlias = await client.GetDecryptedCapsaAsync(server.CapsaId);
#pragma warning restore CS0618
            using var viaMain = await client.GetCapsaAsync(server.CapsaId);

            viaAlias.Id.Should().Be(server.CapsaId);
            viaAlias.Subject.Should().Be(viaMain.Subject);
            viaAlias.Stats.FileCount.Should().Be(1);
        }

        [Fact]
        public async Task CreateAuditEntryAsync_ReturnsTheResponseObject()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = AuditAnswer(true);
            using var client = await server.CreateLoggedInClientAsync();

            var response = await client.CreateAuditEntryAsync(server.CapsaId, new CreateAuditEntryRequest("processed"));

            response.Should().BeOfType<CreateAuditEntryResponse>();
            response.Success.Should().BeTrue();
            var post = server.Transport.Requests.Single(r => r.Method == HttpMethod.Post && r.Path == $"/api/capsas/{server.CapsaId}/audit");
            BodyText(post).Should().NotContain("onBehalfOf");
        }

        [Theory]
        [InlineData("{\"success\":false}")]
        [InlineData("{}")]
        [InlineData("{\"success\":\"yes\"}")]
        public async Task CreateAuditEntryAsync_SuccessIsFalse_UnlessTheServerSaysTrue(string answer)
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = (r, path) => Task.FromResult<HttpResponseMessage?>(
                r.Method == HttpMethod.Post && path.EndsWith("/audit", StringComparison.Ordinal)
                    ? StubHttpHandler.Json(HttpStatusCode.OK, answer)
                    : null);
            using var client = await server.CreateLoggedInClientAsync();

            var response = await client.CreateAuditEntryAsync(server.CapsaId, new CreateAuditEntryRequest("processed"));

            response.Success.Should().BeFalse();
        }

        [Fact]
        public async Task CreateAuditEntryAsync_RefusesANullEntry_BeforeAnyRequest()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            var before = server.Transport.Requests.Count;

            Func<Task> act = () => client.CreateAuditEntryAsync(server.CapsaId, null!);

            (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Message
                .Should().Be("Missing required argument: entry");
            server.Transport.Requests.Count.Should().Be(before);
        }

        [Fact]
        public async Task CreateAuditEntryAsync_SendsTheEntrysOnBehalfOfAsAListOrAsAll()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = AuditAnswer(true);
            using var client = await server.CreateLoggedInClientAsync();

            await client.CreateAuditEntryAsync(server.CapsaId, new CreateAuditEntryRequest("processed") { OnBehalfOf = OnBehalfOf.Parties("party_a", "party_b") });
            await client.CreateAuditEntryAsync(server.CapsaId, new CreateAuditEntryRequest("processed") { OnBehalfOf = OnBehalfOf.All });

            var posts = server.Transport.Requests.Where(r => r.Method == HttpMethod.Post && r.Path.EndsWith("/audit", StringComparison.Ordinal)).Select(BodyText).ToArray();
            posts.Should().HaveCount(2);
            using (var first = System.Text.Json.JsonDocument.Parse(posts[0]))
            {
                first.RootElement.GetProperty("action").GetString().Should().Be("processed");
                first.RootElement.GetProperty("onBehalfOf").EnumerateArray().Select(e => e.GetString()).Should().Equal("party_a", "party_b");
                first.RootElement.TryGetProperty("onBehalfOfAll", out _).Should().BeFalse();
            }

            using (var second = System.Text.Json.JsonDocument.Parse(posts[1]))
            {
                second.RootElement.GetProperty("onBehalfOfAll").GetBoolean().Should().BeTrue();
                second.RootElement.TryGetProperty("onBehalfOf", out _).Should().BeFalse();
            }
        }

        [Fact]
        public async Task CreateAuditEntryAsync_RefusesABadOnBehalfOf_BeforeAnyRequest()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = AuditAnswer(true);
            using var client = await server.CreateLoggedInClientAsync();
            var before = server.Transport.Requests.Count;

            Func<Task> act = () => client.CreateAuditEntryAsync(server.CapsaId, new CreateAuditEntryRequest("processed") { OnBehalfOf = OnBehalfOf.Parties("party_a", "party_a") });

            var ex = (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which;
            ex.Code.Should().Be("INVALID_ON_BEHALF_OF");
            ex.Details!.Value.GetProperty("reason").GetString().Should().Be("duplicate");
            server.Transport.Requests.Count.Should().Be(before);
        }

        private static Func<RecordedRequest, string, Task<HttpResponseMessage?>> AuditAnswer(bool success) => (r, path) =>
            Task.FromResult<HttpResponseMessage?>(
                r.Method == HttpMethod.Post && path.EndsWith("/audit", StringComparison.Ordinal)
                    ? StubHttpHandler.Json(HttpStatusCode.OK, success ? "{\"success\":true}" : "{\"success\":false}")
                    : null);

        [Fact]
        public async Task DownloadFileToAsync_WritesTheBytesToTheStreamAndReturnsTheInfo()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            using var destination = new System.IO.MemoryStream();

            var info = await client.DownloadFileToAsync(server.CapsaId, server.FileId, destination);

            destination.ToArray().Should().Equal(Encoding.UTF8.GetBytes(FakeServer.FileText));
            destination.CanWrite.Should().BeTrue("the stream is left open");
            info.Filename.Should().Be("report.txt");
            info.SafeFilename.Should().Be("report.txt");
            info.Size.Should().Be(Encoding.UTF8.GetByteCount(FakeServer.FileText));
            info.OnBehalfOf.Should().BeNull();
        }

        [Fact]
        public async Task DownloadFileToAsync_CarriesTheRecordedOnBehalfOfAndSendsTheValue()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = DownloadAnswer(server, "\"onBehalfOf\":[\"party_a\",\"party_b\"]");
            using var client = await server.CreateLoggedInClientAsync();
            using var destination = new System.IO.MemoryStream();

            var info = await client.DownloadFileToAsync(server.CapsaId, server.FileId, destination, OnBehalfOf.Parties("party_a", "party_b"));

            info.OnBehalfOf.Should().Equal("party_a", "party_b");
            destination.Length.Should().Be(info.Size);
            server.Transport.Requests.Single(r => r.Path.EndsWith("/download", StringComparison.Ordinal)).Uri!.Query
                .Should().Contain("onBehalfOf=party_a").And.Contain("onBehalfOf=party_b");
        }

        [Fact]
        public async Task DownloadFileToAsync_RefusesAStreamThatCannotBeWritten_AndABadId_BeforeAnyRequest()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = await server.CreateLoggedInClientAsync();
            var before = server.Transport.Requests.Count;
            using var readOnly = new System.IO.MemoryStream(new byte[1], writable: false);

            Func<Task> noStream = () => client.DownloadFileToAsync(server.CapsaId, server.FileId, null!);
            Func<Task> readOnlyStream = () => client.DownloadFileToAsync(server.CapsaId, server.FileId, readOnly);
            Func<Task> badCapsa = () => client.DownloadFileToAsync("bad", server.FileId, new System.IO.MemoryStream());
            Func<Task> badFile = () => client.DownloadFileToAsync(server.CapsaId, "bad", new System.IO.MemoryStream());
            Func<Task> badParty = () => client.DownloadFileToAsync(server.CapsaId, server.FileId, new System.IO.MemoryStream(), OnBehalfOf.Parties("party a"));

            foreach (var act in new[] { noStream, readOnlyStream, badCapsa, badFile })
            {
                (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which.Code.Should().Be("VALIDATION_ERROR");
            }
            var party = (await badParty.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraException>()).Which;
            party.Code.Should().Be("INVALID_ON_BEHALF_OF");
            party.Details!.Value.GetProperty("reason").GetString().Should().Be("malformed");

            server.Transport.Requests.Count.Should().Be(before);
        }

        [Fact]
        public async Task DownloadFileToAsync_WritesNothing_WhenTheDownloadedBytesAreNotTheSignedBlob()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            var tampered = (byte[])server.EncryptedFile.Clone();
            tampered[0] ^= 0xFF;
            server.Override = (r, _) => Task.FromResult<HttpResponseMessage?>(
                r.Uri!.Host == "blob.test.com" ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(tampered) } : null);
            using var client = await server.CreateLoggedInClientAsync();
            using var destination = new System.IO.MemoryStream();

            Func<Task> act = () => client.DownloadFileToAsync(server.CapsaId, server.FileId, destination);

            await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>();
            destination.Length.Should().Be(0);
        }

        private static Func<RecordedRequest, string, Task<HttpResponseMessage?>> DownloadAnswer(FakeServer server, string extraMember) => (r, path) =>
            Task.FromResult<HttpResponseMessage?>(
                path.EndsWith("/download", StringComparison.Ordinal)
                    ? StubHttpHandler.Json(
                        HttpStatusCode.OK,
                        "{\"fileId\":\"" + server.FileId + "\",\"downloadUrl\":\"" + BlobUrl + "\",\"expiresAt\":\"2099-01-01T00:00:00Z\"" + (extraMember.Length == 0 ? string.Empty : "," + extraMember) + "}")
                    : null);

        [Fact]
        public async Task DownloadFileAsync_ReturnsTheRecordedOnBehalfOf_WhenTheServerStatesIt()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = DownloadAnswer(server, "\"onBehalfOf\":[\"party_a\"]");
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId, OnBehalfOf.Parties("party_a"));

            result.OnBehalfOf.Should().Equal("party_a");
            Encoding.UTF8.GetString(result.Data).Should().Be(FakeServer.FileText);
        }

        [Fact]
        public async Task DownloadFileAsync_KeepsAnEmptyListAsAnEmptyList()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = DownloadAnswer(server, "\"onBehalfOf\":[]");
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            result.OnBehalfOf.Should().NotBeNull().And.BeEmpty();
        }

        [Fact]
        public async Task DownloadFileAsync_HasNoOnBehalfOf_WhenTheServerSentNone()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = DownloadAnswer(server, string.Empty);
            using var client = await server.CreateLoggedInClientAsync();

            var result = await client.DownloadFileAsync(server.CapsaId, server.FileId);

            result.OnBehalfOf.Should().BeNull();
        }

        [Theory]
        [InlineData("\"onBehalfOf\":\"party_a\"")]
        [InlineData("\"onBehalfOf\":7")]
        [InlineData("\"onBehalfOf\":{\"party_a\":true}")]
        [InlineData("\"onBehalfOf\":[\"party a\"]")]
        [InlineData("\"onBehalfOf\":[1]")]
        [InlineData("\"onBehalfOf\":null")]
        public async Task DownloadFileAsync_RefusesAnOnBehalfOfThatIsNotAListOfPartyIds_AsInvalidResponse(string member)
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            server.Override = DownloadAnswer(server, member);
            using var client = await server.CreateLoggedInClientAsync();

            Func<Task> act = () => client.DownloadFileAsync(server.CapsaId, server.FileId);

            (await act.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>()).Which.Code.Should().Be("INVALID_RESPONSE");
        }

        [Fact]
        public async Task AddPreviousPrivateKeys_AddsAllOfThem()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(TestKeys.Generate().PrivateKeyBundle);

            client.AddPreviousPrivateKeys(TestKeys.Generate().PrivateKeyBundle, _creatorKey.PrivateKeyBundle);

            using var opened = await client.GetCapsaAsync(server.CapsaId);
            opened.Id.Should().Be(server.CapsaId);
        }

        [Fact]
        public async Task AddPreviousPrivateKeys_KeepsNone_WhenOneIsInvalid()
        {
            var server = await FakeServer.CreateAsync(this, rejectOldTokenOn: null);
            using var client = new CapsaraClient(BaseUrl, server.Options());
            await client.LoginAsync(new AuthCredentials { PartyId = _creatorId, Password = "secret" });
            client.SetPrivateKey(TestKeys.Generate().PrivateKeyBundle);

            Action act = () => client.AddPreviousPrivateKeys(_creatorKey.PrivateKeyBundle, TestHelpers.NotAPrivateKeyBundle);

            act.Should().Throw<Capsara.SDK.Exceptions.CapsaraException>().Which.Code.Should().Be("INVALID_PRIVATE_KEY");
            Func<Task> open = () => client.GetCapsaAsync(server.CapsaId);
            await open.Should().ThrowAsync<Capsara.SDK.Exceptions.CapsaraCapsaException>("the valid key given before the invalid one was not kept");
        }

        [Fact]
        public void AddPreviousPrivateKeys_AcceptsNoKeys()
        {
            using var client = new CapsaraClient(BaseUrl);

            Action act = () => client.AddPreviousPrivateKeys();

            act.Should().NotThrow();
        }

        [Theory]
        [InlineData("https://api.test.com", "https://api.test.com")]
        [InlineData("https://api.test.com/", "https://api.test.com")]
        [InlineData("http://localhost:3000///", "http://localhost:3000")]
        [InlineData("https://api.test.com/v1/", "https://api.test.com/v1")]
        public void BaseUrl_IsTheUrlGivenWithoutTrailingSlashes(string given, string expected)
        {
            using var client = new CapsaraClient(given);

            client.BaseUrl.Should().Be(expected);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("///")]
        [InlineData("api.test.com")]
        [InlineData("/api")]
        [InlineData("ftp://api.test.com")]
        [InlineData("file:///tmp/x")]
        public void Constructor_RefusesABaseUrlThatIsNotAbsoluteHttpOrHttps(string? given)
        {
            Action act = () => new CapsaraClient(given!);

            var ex = act.Should().Throw<Capsara.SDK.Exceptions.CapsaraException>().Which;
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Be("baseUrl must be an absolute http or https URL.");
        }

        #endregion

        private sealed class FakeServer
        {
            public const string FileText = "Quarterly claims report";

            private readonly CapsaraClientTests _owner;

            private FakeServer(CapsaraClientTests owner)
            {
                _owner = owner;
            }

            /// <summary>Retry policy for clients of the tests: no retry at all.</summary>
            public static readonly Capsara.SDK.RetryConfig NoRetry = new Capsara.SDK.RetryConfig { MaxRetries = 0 };

            public StubHttpHandler Transport { get; private set; } = null!;
            public string CapsaId { get; private set; } = string.Empty;
            public string FileId { get; private set; } = string.Empty;
            public string CapsaJson { get; private set; } = string.Empty;
            public byte[] EncryptedFile { get; private set; } = Array.Empty<byte>();

            public string BasePath { get; private set; } = string.Empty;

            public Func<RecordedRequest, string, Task<HttpResponseMessage?>>? Override { get; set; }

            /// <summary>Client options over this server's transport; a retried request records its delay and does not wait.</summary>
            public CapsaraClientOptions Options() => new CapsaraClientOptions
            {
                Transport = Transport,
                Retry = new Capsara.SDK.RetryConfig { Sleeper = (_, _) => Task.CompletedTask }
            };

            public static async Task<FakeServer> CreateAsync(CapsaraClientTests owner, string? rejectOldTokenOn, bool refreshSucceeds = true, bool fullKeychainRecipientFirst = false, HttpStatusCode accountKeyStatus = HttpStatusCode.OK, string basePath = "", int compressibleFileSize = 0)
            {
                var server = new FakeServer(owner) { BasePath = basePath };

                var file = compressibleFileSize > 0
                    ? new FileInput { Filename = "report.txt", Data = Enumerable.Repeat((byte)7, compressibleFileSize).ToArray(), Compress = true }
                    : new FileInput { Filename = "report.txt", Data = Encoding.UTF8.GetBytes(FileText) };
                var creatorKey = owner._creatorKey.ForParty(owner._creatorId);
                var built = await TestHelpers.BuildCapsaAsync(
                    owner._creatorId,
                    owner._creatorKey,
                    owner._recipientId,
                    owner._recipientKey,
                    files: new[] { file });

                var response = TestHelpers.ResponseObjectFor(built, owner._creatorId, owner._creatorKey, owner._creatorId);
                if (fullKeychainRecipientFirst)
                {
                    ServiceTestHelpers.WithFullKeychain(response, built, owner._recipientId);
                }

                server.CapsaId = built.Capsa.PackageId;
                server.FileId = built.Files[0].Metadata.FileId;
                var capsaJson = response.ToJsonString();
                server.CapsaJson = capsaJson;
                var keysJson = TestHelpers.ToJson(new { parties = new[] { creatorKey } });
                var downloadJson = TestHelpers.ToJson(new { fileId = server.FileId, downloadUrl = BlobUrl, expiresAt = DateTimeOffset.UtcNow.AddHours(1).ToString("o") });
                var loginResponse = TestHelpers.CreateMockAuthResponse(owner._creatorId);
                loginResponse.AccessToken = "old-token";
                loginResponse.RefreshToken = "refresh-1";
                var loginJson = TestHelpers.ToJson(loginResponse);
                var encryptedFile = built.Files[0].Data;
                server.EncryptedFile = encryptedFile;

                server.Transport = new StubHttpHandler(async r =>
                {
                    var path = r.Path.StartsWith(server.BasePath + "/", StringComparison.Ordinal) ? r.Path.Substring(server.BasePath.Length) : r.Path;
                    if (server.Override != null)
                    {
                        var overridden = await server.Override(r, path).ConfigureAwait(false);
                        if (overridden != null)
                        {
                            return overridden;
                        }
                    }

                    if (r.Uri!.Host == "blob.test.com")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(encryptedFile) };
                    }

                    if (path == "/api/auth/login")
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, loginJson);
                    }

                    if (path == "/api/auth/refresh")
                    {
                        return refreshSucceeds
                            ? StubHttpHandler.TokenResponse("new-token", "refresh-2")
                            : StubHttpHandler.Json(HttpStatusCode.Unauthorized, "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}");
                    }

                    if (rejectOldTokenOn != null && r.BearerToken == "old-token" && path.StartsWith(rejectOldTokenOn, StringComparison.Ordinal))
                    {
                        return StubHttpHandler.Unauthorized();
                    }

                    if (path == "/api/auth/logout")
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, "{}");
                    }

                    if (path == "/api/account/key" && r.Method == HttpMethod.Post)
                    {
                        return accountKeyStatus == HttpStatusCode.OK
                            ? StubHttpHandler.Json(HttpStatusCode.OK, "{\"publicKeyBundle\":" + System.Text.Json.JsonSerializer.Serialize(TestKeys.Secondary.PublicKeyBundle) + ",\"publicKeyFingerprint\":\"fp\"}")
                            : StubHttpHandler.Json(accountKeyStatus, "{\"error\":{\"code\":\"INTERNAL_SERVER_ERROR\",\"message\":\"An unexpected error occurred\"}}");
                    }

                    if (path == "/api/party/keys")
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, keysJson);
                    }

                    if (path.EndsWith("/download", StringComparison.Ordinal))
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, downloadJson);
                    }

                    if (path == "/api/capsas/" + server.CapsaId)
                    {
                        return StubHttpHandler.Json(HttpStatusCode.OK, capsaJson);
                    }

                    return StubHttpHandler.Json(HttpStatusCode.NotFound, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"Not found\"}}");
                });

                return server;
            }

            public async Task<CapsaraClient> CreateLoggedInClientAsync()
            {
                var client = new CapsaraClient(BaseUrl + BasePath, Options());
                await client.LoginAsync(new AuthCredentials { PartyId = _owner._creatorId, Password = "secret" });
                client.SetPrivateKey(_owner._creatorKey.PrivateKeyBundle);
                return client;
            }
        }
    }
}
