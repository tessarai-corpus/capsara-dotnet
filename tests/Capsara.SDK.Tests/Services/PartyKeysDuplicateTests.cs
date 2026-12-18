using System.Text;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Internal.Services;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>The party keys reader refuses an answer that holds two records for one party.</summary>
    public class PartyKeysDuplicateTests
    {
        private static byte[] Body(params string[] ids)
        {
            var records = string.Join(",", System.Linq.Enumerable.Select(ids, id =>
                "{\"id\":\"" + id + "\",\"fingerprint\":\"" + new string('a', 64) + "\",\"publicKeyBundle\":{}}"));
            return Encoding.UTF8.GetBytes("{\"parties\":[" + records + "]}");
        }

        /// <summary>Two records with the same id refuse the whole answer.</summary>
        [Fact]
        public void ReadPartyKeysBody_TwoRecordsForOneParty_IsInvalidResponse()
        {
            var ex = Assert.Throws<CapsaraException>(() => KeyService.ReadPartyKeysBody(Body("party_a", "party_b", "party_a")));

            ex.Code.Should().Be("INVALID_RESPONSE");
            ex.Message.Should().Be(KeyService.InvalidPartyKeysResponseMessage);
        }

        /// <summary>Ids that differ only in case are two parties.</summary>
        [Fact]
        public void ReadPartyKeysBody_IdsThatDifferInCase_AreTwoParties()
        {
            KeyService.ReadPartyKeysBody(Body("party_a", "party_A")).Should().HaveCount(2);
        }

        /// <summary>A record with a null id refuses the whole answer.</summary>
        [Fact]
        public void ReadPartyKeysBody_NullId_IsInvalidResponse()
        {
            var body = Encoding.UTF8.GetBytes("{\"parties\":[{\"id\":null,\"fingerprint\":\"" + new string('a', 64) + "\",\"publicKeyBundle\":{}}]}");

            var ex = Assert.Throws<CapsaraException>(() => KeyService.ReadPartyKeysBody(body));

            ex.Code.Should().Be("INVALID_RESPONSE");
        }

        /// <summary>Distinct ids are all kept, in answer order.</summary>
        [Fact]
        public void ReadPartyKeysBody_DistinctIds_AreKeptInOrder()
        {
            var keys = KeyService.ReadPartyKeysBody(Body("party_b", "party_a"));

            keys.Should().HaveCount(2);
            keys[0].Id.Should().Be("party_b");
            keys[1].Id.Should().Be("party_a");
        }
    }
}
