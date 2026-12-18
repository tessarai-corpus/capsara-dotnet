using System;
using System.Net;
using System.Threading.Tasks;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// A builder, and a call that decrypts, each work on their own copy of the creator's private key:
    /// SetPrivateKey and a builder's Dispose never overwrite a copy another holder still uses.
    /// </summary>
    [Collection("SharedKeys")]
    public class CapsaraClientKeyCopiesTests : IDisposable
    {
        private const string RecipientId = "party_recipient_copies";

        private readonly string _creatorId = TestHelpers.GeneratePartyId();
        private readonly TestKey _keyA = TestKeys.Primary;
        private readonly TestKey _keyB = TestKeys.Secondary;
        private readonly TestKey _recipientKey = TestKeys.Tertiary;
        private readonly TaskCompletionSource<bool> _gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly CapsaraClient _client;
        private string? _capsaPath;
        private bool _holdLimits;
        private string _capsaJson = string.Empty;

        public CapsaraClientKeyCopiesTests()
        {
            var transport = new StubHttpHandler(async r =>
            {
                if (r.Path == "/api/auth/login")
                {
                    return StubHttpHandler.Json(HttpStatusCode.OK, TestHelpers.ToJson(TestHelpers.CreateMockAuthResponse(_creatorId)));
                }

                if (_holdLimits && r.Path == "/api/limits")
                {
                    await _gate.Task;
                    return StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{}");
                }

                if (_capsaPath != null && r.Path == _capsaPath)
                {
                    await _gate.Task;
                    return StubHttpHandler.Json(HttpStatusCode.OK, _capsaJson);
                }

                return StubHttpHandler.Json(HttpStatusCode.InternalServerError, "{}");
            });
            _client = new CapsaraClient("https://api.test.com", new CapsaraClientOptions { Transport = transport, Retry = new RetryConfig { MaxRetries = 0 } });
            _client.LoginAsync(new AuthCredentials(_creatorId, "pw")).GetAwaiter().GetResult();
        }

        public void Dispose() => _client.Dispose();

        private async Task<CapsaBuilder> ReadyAsync()
        {
            var builder = await _client.CreateCapsaBuilderAsync();
            return builder.AddRecipient(RecipientId).WithSubject("subject").WithExpiration(DateTimeOffset.UtcNow.AddDays(30));
        }

        /// <summary>Builds with the parties' keys and checks the capsa verifies as signed by the creator's key given.</summary>
        private async Task VerifiesAsSignedByAsync(CapsaBuilder builder, TestKey creatorKey)
        {
            var built = await builder.BuildAsync(new[] { creatorKey.ForParty(_creatorId), _recipientKey.ForParty(RecipientId) });
            var json = TestHelpers.ResponseJsonFor(built, _creatorId, creatorKey, RecipientId);

            CapsaraClient.VerifyCapsa(json, built.Capsa.PackageId).CreatorKeyFingerprint.Should().Be(creatorKey.Fingerprint);
        }

        [Fact]
        public async Task ABuilderMadeBeforeSetPrivateKey_StillSignsWithTheKeyItWasMadeWith()
        {
            _client.SetPrivateKey(_keyA.PrivateKeyBundle);
            using var before = await ReadyAsync();

            _client.SetPrivateKey(_keyB.PrivateKeyBundle);

            await VerifiesAsSignedByAsync(before, _keyA);
            using var after = await ReadyAsync();
            await VerifiesAsSignedByAsync(after, _keyB);
        }

        [Fact]
        public async Task ABuilderWhoseLimitsAreLoadingWhenSetPrivateKeyRuns_SignsWithTheKeyItWasAskedWith()
        {
            _holdLimits = true;
            _client.SetPrivateKey(_keyA.PrivateKeyBundle);

            var pending = _client.CreateCapsaBuilderAsync();
            _client.SetPrivateKey(_keyB.PrivateKeyBundle);
            _gate.SetResult(true);

            using var builder = await pending;
            await VerifiesAsSignedByAsync(
                builder.AddRecipient(RecipientId).WithSubject("subject").WithExpiration(DateTimeOffset.UtcNow.AddDays(30)), _keyA);
        }

        [Fact]
        public async Task DisposingABuilder_OverwritesOnlyItsOwnCopy()
        {
            _client.SetPrivateKey(_keyA.PrivateKeyBundle);
            var disposed = await ReadyAsync();
            using var kept = await ReadyAsync();

            disposed.Dispose();

            await VerifiesAsSignedByAsync(kept, _keyA);
            using var later = await ReadyAsync();
            await VerifiesAsSignedByAsync(later, _keyA);
        }

        [Fact]
        public async Task AGetCapsaInFlight_KeepsTheKeyItStartedWithWhenSetPrivateKeyRuns()
        {
            _client.SetPrivateKey(_keyA.PrivateKeyBundle);
            CapsaBuilder builder = await ReadyAsync();
            BuiltCapsa built;
            using (builder)
            {
                built = await builder.BuildAsync(new[] { _keyA.ForParty(_creatorId), _recipientKey.ForParty(RecipientId) });
            }

            var id = built.Capsa.PackageId;
            _capsaPath = "/api/capsas/" + id;
            _capsaJson = TestHelpers.ResponseJsonFor(built, _creatorId, _keyA, _creatorId);
            _client.SetPrivateKey(_keyA.PrivateKeyBundle);

            var pending = _client.GetCapsaAsync(id);
            _client.SetPrivateKey(_keyB.PrivateKeyBundle);
            _gate.SetResult(true);

            (await pending).Id.Should().Be(id);
        }
    }
}
