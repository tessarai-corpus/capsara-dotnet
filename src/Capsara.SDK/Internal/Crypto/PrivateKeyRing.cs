using System;
using System.Collections.Generic;
using Capsara.SDK.Exceptions;

namespace Capsara.SDK.Internal.Crypto
{
    /// <summary>
    /// The current private key bundle and the bundles held before a rotation, looked up by the
    /// fingerprint of the public bundle each derives. A bundle is validated when it enters the
    /// ring, so the ring never holds an invalid one when a capsa arrives.
    /// </summary>
    internal sealed class PrivateKeyRing
    {
        private readonly object _lock = new();
        private readonly List<LoadedPrivateKeyBundle> _previous = new();
        private LoadedPrivateKeyBundle? _current;

        /// <summary>The current private key bundle, or null when none is set.</summary>
        public LoadedPrivateKeyBundle? Current
        {
            get { lock (_lock) { return _current; } }
        }

        /// <summary>True when a current private key bundle is set.</summary>
        public bool HasCurrent
        {
            get { lock (_lock) { return _current != null; } }
        }

        /// <summary>
        /// Replace the current private key bundle. The bundle that is replaced is overwritten: it was the
        /// client's own copy, and a builder or a call in flight works on a copy of its own.
        /// </summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        public void SetCurrent(string? privateKeyBundle)
        {
            var loaded = Load(privateKeyBundle);

            lock (_lock)
            {
                var replaced = _current;
                _current = loaded;
                if (replaced != null && !_previous.Contains(replaced))
                {
                    replaced.Dispose();
                }
            }
        }

        /// <summary>
        /// A ring of copies of every bundle held now, for one call to work on; <see cref="Clear"/> overwrites the
        /// copies when the call ends, and the ring this was taken from is unaffected.
        /// </summary>
        public PrivateKeyRing Snapshot()
        {
            lock (_lock)
            {
                var copy = new PrivateKeyRing();
                copy._current = _current?.Copy();
                foreach (var bundle in _previous)
                {
                    copy._previous.Add(bundle.Copy());
                }

                return copy;
            }
        }

        /// <summary>Add a private key bundle held before a rotation.</summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        public void AddPrevious(string? privateKeyBundle)
        {
            var loaded = Load(privateKeyBundle);

            lock (_lock)
            {
                if (_previous.Exists(known => SameKey(known, loaded)))
                {
                    // Already held: this second copy is not kept
                    loaded.Dispose();
                    return;
                }
                _previous.Add(loaded);
            }
        }

        /// <summary>Add several private key bundles held before a rotation. Every one is loaded before any is kept.</summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        public void AddPreviousAll(string[] privateKeyBundles)
        {
            var loaded = new List<LoadedPrivateKeyBundle>();
            try
            {
                foreach (var bundle in privateKeyBundles)
                {
                    loaded.Add(Load(bundle));
                }
            }
            catch
            {
                foreach (var bundle in loaded) bundle.Dispose();
                throw;
            }

            lock (_lock)
            {
                foreach (var bundle in loaded)
                {
                    if (_previous.Exists(known => SameKey(known, bundle)))
                    {
                        // Already held: this second copy is not kept
                        bundle.Dispose();
                        continue;
                    }
                    _previous.Add(bundle);
                }
            }
        }

        /// <summary>Make a new bundle current and keep the replaced one as a previous bundle.</summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        public void Rotate(string? newPrivateKeyBundle)
        {
            var loaded = Load(newPrivateKeyBundle);

            lock (_lock)
            {
                // A capsa already received stays wrapped to the bundle that was current when it
                // was built, so the replaced bundle is kept
                if (_current != null && !SameKey(_current, loaded) && !_previous.Exists(known => SameKey(known, _current)))
                {
                    _previous.Add(_current);
                }
                _current = loaded;
            }
        }

        /// <summary>
        /// The bundle whose public half has this fingerprint, or null: the current one first,
        /// then earlier ones in the order they were added.
        /// </summary>
        public LoadedPrivateKeyBundle? FindByFingerprint(string fingerprint)
        {
            if (string.IsNullOrEmpty(fingerprint)) return null;

            lock (_lock)
            {
                if (_current != null && Matches(_current, fingerprint)) return _current;

                foreach (var bundle in _previous)
                {
                    if (Matches(bundle, fingerprint)) return bundle;
                }

                return null;
            }
        }

        /// <summary>Drop all bundles and overwrite their private values.</summary>
        public void Clear()
        {
            lock (_lock)
            {
                _current?.Dispose();
                foreach (var bundle in _previous) bundle.Dispose();
                _current = null;
                _previous.Clear();
            }
        }

        /// <summary>Ring holding a single current bundle.</summary>
        public static PrivateKeyRing FromCurrent(string privateKeyBundle)
        {
            var ring = new PrivateKeyRing();
            ring.SetCurrent(privateKeyBundle);
            return ring;
        }

        /// <summary>Error code for a private key bundle the SDK cannot use.</summary>
        internal const string InvalidPrivateKeyCode = SuiteCodes.InvalidPrivateKey;

        /// <summary>Loads a private key bundle from its text, as a caller-facing error on failure.</summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        internal static LoadedPrivateKeyBundle Load(string? privateKeyBundle)
        {
            try
            {
                return KeyBundles.LoadPrivateBundle(privateKeyBundle);
            }
            catch (SuiteException ex)
            {
                throw new CapsaraException(ex.Message, ex.Code, 0, null, null, ex);
            }
        }

        /// <summary>Fingerprint of the public bundle a private bundle text derives.</summary>
        /// <exception cref="CapsaraException">INVALID_PRIVATE_KEY.</exception>
        internal static string FingerprintOf(string privateKeyBundle)
        {
            using var loaded = Load(privateKeyBundle);
            return loaded.Fingerprint;
        }

        private static bool SameKey(LoadedPrivateKeyBundle a, LoadedPrivateKeyBundle b) => Matches(a, b.Fingerprint);

        private static bool Matches(LoadedPrivateKeyBundle bundle, string fingerprint) =>
            string.Equals(bundle.Fingerprint, fingerprint, StringComparison.Ordinal);
    }
}
