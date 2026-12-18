using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Capsara.SDK.Builder;
using Capsara.SDK.Exceptions;
using Capsara.SDK.Models;
using Capsara.SDK.Tests.Helpers;
using FluentAssertions;
using Xunit;

namespace Capsara.SDK.Tests.Builder
{
    /// <summary>
    /// Runs the shared file name vectors against the builder's file name check.
    /// </summary>
    [Collection("SharedKeys")]
    public class FilenameCheckTests
    {
        private static readonly byte[] Content = Encoding.UTF8.GetBytes("x");
        private readonly string _privateKey;

        public FilenameCheckTests(SharedKeyFixture fixture)
        {
            _privateKey = fixture.PrimaryKey.PrivateKeyBundle;
        }

        private CapsaBuilder NewBuilder() => new CapsaBuilder("party_creator", _privateKey);

        private static void ShouldBeValidationError(Action act)
        {
            act.Should().Throw<CapsaraException>().Which.Code.Should().Be("VALIDATION_ERROR");
        }

        [Theory]
        [MemberData(nameof(SafeFilenameVectors.SendCases), MemberType = typeof(SafeFilenameVectors))]
        public void AddFile_MatchesVector(string name, string input, bool rejectOnSend)
        {
            using var builder = NewBuilder();
            Action act = () => builder.AddFile(Content, input);

            if (rejectOnSend)
            {
                ShouldBeValidationError(act);
                builder.GetFileCount().Should().Be(0, name);
            }
            else
            {
                act.Should().NotThrow(name);
            }
        }

        [Fact]
        public void AddFile_RejectedName_MessageDoesNotEchoName()
        {
            using var builder = NewBuilder();
            Action act = () => builder.AddTextFile("../../.ssh/authorized_keys", "x");

            var ex = act.Should().Throw<CapsaraException>().Which;
            ex.Code.Should().Be("VALIDATION_ERROR");
            ex.Message.Should().Contain("path separator").And.NotContain("authorized_keys");
        }

        [Fact]
        public void AddFile_NullName_IsRejected()
        {
            using var builder = NewBuilder();
            ShouldBeValidationError(() => builder.AddFile(new FileInput { Data = Content, Filename = null! }));
        }

        [Fact]
        public void EveryAddFileEntryPoint_IsChecked()
        {
            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllBytes(path, Content);
            try
            {
                using var builder = NewBuilder();
                ShouldBeValidationError(() => builder.AddFile(FileInput.FromBytes(Content, "../x.txt")));
                ShouldBeValidationError(() => builder.AddFile(Content, "a/b.txt", "text/plain"));
                ShouldBeValidationError(() => builder.AddFile(new MemoryStream(Content), "a\\b.txt"));
                ShouldBeValidationError(() => builder.AddFile(path, "../x.txt"));
                ShouldBeValidationError(() => builder.AddFiles(FileInput.FromBytes(Content, "..")));
                ShouldBeValidationError(() => builder.AddFiles(new List<FileInput> { FileInput.FromBytes(Content, "a/b") }));
                ShouldBeValidationError(() => builder.AddTextFile("a/b.txt", "x"));
                ShouldBeValidationError(() => builder.AddJsonFile("a\\b.json", new { }));
                builder.GetFileCount().Should().Be(0);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void PathEntryPoints_UseFileNamePart()
        {
            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
            File.WriteAllBytes(path, Content);
            try
            {
                using var builder = NewBuilder();
                builder.AddFile(path);
                builder.AddFiles(path);
                builder.AddFiles(new List<string> { path });
                builder.GetFileCount().Should().Be(3);
            }
            finally
            {
                File.Delete(path);
            }
        }
    }
}
