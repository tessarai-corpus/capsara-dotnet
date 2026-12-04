using System;
using System.Collections.Generic;
using System.Linq;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Golden
{
    /// <summary>
    /// Golden tests for audit operations: request construction, validation, and action types.
    /// </summary>
    public class AuditGoldenTests
    {
        #region Request Construction Tests

        [Fact]
        public void CreateAuditEntryRequest_DefaultConstructor_SetsLogAction()
        {
            // Act
            var request = new CreateAuditEntryRequest();

            // Assert
            request.Action.Should().Be(AuditActions.Log);
            request.Details.Should().BeNull();
        }

        [Fact]
        public void CreateAuditEntryRequest_WithActionAndDetails_SetsCorrectly()
        {
            // Arrange
            var details = new Dictionary<string, object> { ["note"] = "Processed claim" };

            // Act
            var request = new CreateAuditEntryRequest(AuditActions.Processed, details);

            // Assert
            request.Action.Should().Be("processed");
            request.Details.Should().ContainKey("note");
            request.Details!["note"].Should().Be("Processed claim");
        }

        #endregion

        #region Action Types Tests

        [Fact]
        public void AuditActions_DefinesAllExpectedConstants()
        {
            // Assert
            AuditActions.Created.Should().Be("created");
            AuditActions.Accessed.Should().Be("accessed");
            AuditActions.FileDownloaded.Should().Be("file_downloaded");
            AuditActions.Processed.Should().Be("processed");
            AuditActions.Expired.Should().Be("expired");
            AuditActions.SoftDeleted.Should().Be("soft_deleted");
            AuditActions.HardDeleted.Should().Be("hard_deleted");
            AuditActions.WebhookDelivered.Should().Be("webhook.delivered");
            AuditActions.WebhookFailed.Should().Be("webhook.failed");
            AuditActions.Log.Should().Be("log");
        }

        [Fact]
        public void AuditActions_MatchExactlyTheActionsTheServerEmits()
        {
            var values = typeof(AuditActions)
                .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
                .Select(f => (string)f.GetValue(null)!)
                .OrderBy(v => v, System.StringComparer.Ordinal)
                .ToArray();

            values.Should().Equal(new[]
            {
                "accessed", "created", "expired", "file_downloaded", "hard_deleted",
                "log", "processed", "soft_deleted", "webhook.delivered", "webhook.failed"
            });
        }

        [Fact]
        public void AuditEntry_ReadsUserAgentFromTheServerField()
        {
            var entry = System.Text.Json.JsonSerializer.Deserialize<AuditEntry>(
                "{\"timestamp\":\"t\",\"party\":\"p\",\"action\":\"accessed\",\"ipAddress\":\"1.2.3.4\",\"userAgent\":\"ua/1\",\"deviceFingerprint\":\"df\"}")!;

            entry.UserAgent.Should().Be("ua/1");
            entry.IpAddress.Should().Be("1.2.3.4");
            typeof(AuditEntry).GetProperty("DeviceFingerprint").Should().BeNull();
        }

        [Fact]
        public void AuditEntry_WithoutUserAgent_LeavesItNull()
        {
            var entry = System.Text.Json.JsonSerializer.Deserialize<AuditEntry>(
                "{\"timestamp\":\"t\",\"party\":\"p\",\"action\":\"accessed\"}")!;

            entry.UserAgent.Should().BeNull();
        }

        #endregion

        #region Validation Tests

        [Fact]
        public void GetAuditEntriesFilters_DefaultValues()
        {
            // Act
            var filters = new GetAuditEntriesFilters();

            // Assert
            filters.Action.Should().BeNull();
            filters.Party.Should().BeNull();
            filters.Page.Should().BeNull();
            filters.Limit.Should().BeNull();
        }

        #endregion
    }
}
