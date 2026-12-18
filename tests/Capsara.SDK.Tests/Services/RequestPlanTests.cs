using System.Collections.Generic;
using System.Linq;
using System.Text;
using Capsara.SDK.Internal.Services;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Services
{
    /// <summary>
    /// Greedy split of built capsas into send requests by total bytes and capsa JSON field bytes.
    /// </summary>
    public class RequestPlanTests
    {
        private const long Big = 2L * 1024 * 1024 * 1024;
        private const long FieldFallback = 64L * 1024 * 1024;

        private static int[][] Plan(long maxRequest, long maxField, params (long Json, long Files)[] costs) =>
            UploadService.PlanRequests(costs.Select(c => (c.Json, c.Files)).ToList(), maxRequest, maxField)
                .Select(g => g.ToArray())
                .ToArray();

        [Fact]
        public void TwoCapsasAtExactlyTheRequestLimit_ShareOneRequest()
        {
            Plan(1000, FieldFallback, (100, 400), (100, 400)).Should().HaveCount(1);
        }

        [Fact]
        public void OneByteOverTheRequestLimit_StartsASecondRequest()
        {
            Plan(1000, FieldFallback, (100, 400), (101, 400)).Should().HaveCount(2);
        }

        [Fact]
        public void ThreeCapsasOverTheFieldLimit_SplitIntoTwoRequests()
        {
            var plan = Plan(Big, 1000, (400, 0), (400, 0), (400, 0));

            plan.Should().HaveCount(2);
            plan[0].Should().Equal(0, 1);
            plan[1].Should().Equal(2);
        }

        [Fact]
        public void JsonEqualToTheFieldLimit_Fits()
        {
            Plan(Big, 1000, (500, 0), (500, 0)).Should().HaveCount(1);
        }

        [Fact]
        public void OversizedCapsa_GoesAloneBetweenSmallOnes()
        {
            var plan = Plan(Big, 1000, (10, 0), (1500, 0), (10, 0));

            plan.Select(g => g.Length).Should().Equal(1, 1, 1);
            plan.SelectMany(g => g).Should().Equal(0, 1, 2);
        }

        [Fact]
        public void FallbackFieldLimit_PutsThreeSmallCapsasTogether()
        {
            Plan(Big, FieldFallback, (400, 0), (400, 0), (400, 0)).Should().HaveCount(1);
        }

        [Fact]
        public void EmptyInput_PlansNoRequests()
        {
            Plan(Big, FieldFallback).Should().BeEmpty();
        }

        [Fact]
        public void CapsaJson_AccentedLabelsAndTags_RoundTripToTheSameStrings()
        {
            var label = "Caf\u00e9 r\u00e9sum\u00e9 \u2013 na\u00efve";
            var tags = new[] { "\u00fcber", "S\u00e3o Paulo", "\u65e5\u672c\u8a9e", "😀", "<b>&'" };
            var notes = "line1\nline2\t\"q\"\\ \u0001 \u007f \u2028 \u00a0";

            var json = Capsara.SDK.Internal.Upload.MultipartBuilder.SerializeCapsa(new { label, tags, notes });
            using var doc = System.Text.Json.JsonDocument.Parse(Encoding.UTF8.GetBytes(json));
            var root = doc.RootElement;

            root.GetProperty("label").GetString().Should().Be(label);
            root.GetProperty("tags").EnumerateArray().Select(t => t.GetString()).Should().Equal(tags);
            root.GetProperty("notes").GetString().Should().Be(notes);
        }

        [Fact]
        public void MultibyteJson_IsMeasuredInUtf8Bytes()
        {
            var json = new string('\u20ac', 200);
            long bytes = Encoding.UTF8.GetByteCount(json);

            bytes.Should().Be(600);
            Plan(Big, 1000, (bytes, 0), (bytes, 0)).Should().HaveCount(2);
        }
    }
}
