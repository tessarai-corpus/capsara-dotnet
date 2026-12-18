using System;
using System.Collections.Generic;
using Capsara.SDK.Internal.Crypto;

namespace Capsara.SDK.Internal
{
    internal sealed class CachedFileMetadata
    {
        public string FileId { get; set; } = string.Empty;
        public string IV { get; set; } = string.Empty;
        public string AuthTag { get; set; } = string.Empty;
        public bool Compressed { get; set; }

        /// <summary>The signed size of the encrypted blob in bytes.</summary>
        public long Size { get; set; }

        /// <summary>The signed SHA-256 of the encrypted blob, lowercase hex.</summary>
        public string Hash { get; set; } = string.Empty;

        /// <summary>The signed size of the content before compression, when the file is compressed.</summary>
        public long? OriginalSize { get; set; }
        public string EncryptedFilename { get; set; } = string.Empty;
        public string FilenameIV { get; set; } = string.Empty;
        public string FilenameAuthTag { get; set; } = string.Empty;
    }

    internal sealed class CapsaCacheEntry : IDisposable
    {
        private byte[] _masterKey;
        private bool _disposed;

        public CapsaCacheEntry(byte[] masterKey)
        {
            _masterKey = masterKey ?? throw new ArgumentNullException(nameof(masterKey));
        }

        /// <summary>Caller is responsible for clearing the returned copy.</summary>
        public byte[] GetMasterKey()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(CapsaCacheEntry));

            var copy = new byte[_masterKey.Length];
            Array.Copy(_masterKey, copy, _masterKey.Length);
            return copy;
        }

        public Dictionary<string, CachedFileMetadata> Files { get; set; } = new();
        public DateTimeOffset CachedAt { get; set; }

        /// <summary>Where the entry stands in the order of stores: the lowest is evicted first.</summary>
        public long Order { get; set; }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            SecureMemory.Clear(_masterKey);
            _masterKey = Array.Empty<byte>();
        }
    }

    /// <summary>
    /// In-memory cache for decrypted capsa master keys and file metadata.
    /// Master keys stored in memory only; securely zeroed on eviction, Dispose, or TTL expiry.
    /// </summary>
    internal sealed class CapsaCache : IDisposable
    {
        private readonly Dictionary<string, CapsaCacheEntry> _cache = new();
        private readonly object _lock = new();
        private readonly TimeSpan _ttl;
        private readonly int _maxSize;
        private readonly Func<DateTimeOffset> _clock;
        private bool _disposed;
        private long _generation;

        // The next entry's place in the order of stores; only used under the lock
        private long _nextOrder;

        public const int DefaultMaxSize = 100;

        public CapsaCache(TimeSpan? ttl = null, int? maxSize = null, Func<DateTimeOffset>? clock = null)
        {
            _clock = clock ?? (() => DateTimeOffset.UtcNow);
            _ttl = ttl ?? TimeSpan.FromMinutes(5);
            _maxSize = maxSize ?? DefaultMaxSize;
        }

        /// <summary>
        /// The cache's generation, advanced by every <see cref="ClearAll"/>. A fetch reads it before it starts and
        /// stores its key with <see cref="SetIfCurrent"/>, so a fetch that was in flight when the cache was cleared
        /// does not put its key back.
        /// </summary>
        public long Generation
        {
            get
            {
                lock (_lock)
                {
                    return _generation;
                }
            }
        }

        public void Set(string capsaId, byte[] masterKey, CachedFileMetadata[] files)
        {
            ThrowIfDisposed();

            lock (_lock)
            {
                Store(capsaId, masterKey, files);
            }
        }

        /// <summary>
        /// Stores the entry only when the cache has not been cleared or disposed since <paramref name="generation"/>
        /// was read. Returns whether it was stored.
        /// </summary>
        public bool SetIfCurrent(string capsaId, byte[] masterKey, CachedFileMetadata[] files, long generation)
        {
            lock (_lock)
            {
                if (_disposed || generation != _generation)
                {
                    return false;
                }

                Store(capsaId, masterKey, files);
                return true;
            }
        }

        private void Store(string capsaId, byte[] masterKey, CachedFileMetadata[] files)
        {
            if (_cache.TryGetValue(capsaId, out var existing))
            {
                existing.Dispose();
                _cache.Remove(capsaId);
            }

            while (_cache.Count >= _maxSize)
            {
                EvictOldest();
            }

            var fileDict = new Dictionary<string, CachedFileMetadata>();
            foreach (var file in files)
            {
                fileDict[file.FileId] = file;
            }

            var keyCopy = new byte[masterKey.Length];
            Array.Copy(masterKey, keyCopy, masterKey.Length);

            _cache[capsaId] = new CapsaCacheEntry(keyCopy)
            {
                Files = fileDict,
                CachedAt = _clock(),
                Order = _nextOrder++
            };
        }

        /// <summary>Caller must clear the returned array.</summary>
        public byte[]? GetMasterKey(string capsaId)
        {
            ThrowIfDisposed();

            lock (_lock)
            {
                if (!_cache.TryGetValue(capsaId, out var entry))
                    return null;

                if (IsExpired(entry))
                {
                    entry.Dispose();
                    _cache.Remove(capsaId);
                    return null;
                }

                return entry.GetMasterKey();
            }
        }

        public CachedFileMetadata? GetFileMetadata(string capsaId, string fileId)
        {
            ThrowIfDisposed();

            lock (_lock)
            {
                if (!_cache.TryGetValue(capsaId, out var entry))
                    return null;

                if (IsExpired(entry))
                {
                    entry.Dispose();
                    _cache.Remove(capsaId);
                    return null;
                }

                return entry.Files.TryGetValue(fileId, out var metadata) ? metadata : null;
            }
        }

        public void Clear(string capsaId)
        {
            lock (_lock)
            {
                if (_cache.TryGetValue(capsaId, out var entry))
                {
                    entry.Dispose();
                    _cache.Remove(capsaId);
                }
            }
        }

        public void ClearAll()
        {
            lock (_lock)
            {
                _generation++;
                foreach (var entry in _cache.Values)
                {
                    entry.Dispose();
                }
                _cache.Clear();
            }
        }

        public int Count
        {
            get
            {
                lock (_lock)
                {
                    return _cache.Count;
                }
            }
        }

        public void Prune()
        {
            lock (_lock)
            {
                var now = _clock();
                var toRemove = new List<string>();

                foreach (var kvp in _cache)
                {
                    if (now - kvp.Value.CachedAt > _ttl)
                    {
                        toRemove.Add(kvp.Key);
                    }
                }

                foreach (var key in toRemove)
                {
                    if (_cache.TryGetValue(key, out var entry))
                    {
                        entry.Dispose();
                        _cache.Remove(key);
                    }
                }
            }
        }

        // Evicts the entry stored first, even when several were stored at the same instant
        private void EvictOldest()
        {
            string? oldestKey = null;
            var oldestOrder = long.MaxValue;

            foreach (var kvp in _cache)
            {
                if (kvp.Value.Order < oldestOrder)
                {
                    oldestOrder = kvp.Value.Order;
                    oldestKey = kvp.Key;
                }
            }

            if (oldestKey != null && _cache.TryGetValue(oldestKey, out var entry))
            {
                entry.Dispose();
                _cache.Remove(oldestKey);
            }
        }

        private bool IsExpired(CapsaCacheEntry entry)
        {
            return _clock() - entry.CachedAt > _ttl;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(CapsaCache));
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            ClearAll();
        }
    }
}
