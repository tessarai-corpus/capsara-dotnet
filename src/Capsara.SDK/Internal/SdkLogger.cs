using System;

namespace Capsara.SDK.Internal
{
    /// <summary>
    /// The SDK's single message channel. Every warning and retry notice goes through the caller's logger;
    /// with no logger the messages are discarded, so the SDK writes nothing to stdout or stderr.
    /// </summary>
    internal sealed class SdkLogger
    {
        private readonly Action<string>? _sink;

        private SdkLogger(Action<string>? sink)
        {
            _sink = sink;
        }

        /// <summary>A logger that discards every message.</summary>
        public static SdkLogger Silent { get; } = new SdkLogger(null);

        /// <summary>Wrap the caller's logger callback; null gives the silent logger.</summary>
        /// <param name="sink">The caller's logger, or null to discard every message.</param>
        public static SdkLogger Create(Action<string>? sink) => sink == null ? Silent : new SdkLogger(sink);

        /// <summary>Report a message. A logger that throws never breaks the SDK call.</summary>
        /// <param name="message">The message.</param>
        public void Log(string message)
        {
            if (_sink == null)
            {
                return;
            }

            try
            {
                _sink(message);
            }
            catch (Exception)
            {
                // The caller's logger failed; the SDK call carries on regardless.
            }
        }
    }
}
