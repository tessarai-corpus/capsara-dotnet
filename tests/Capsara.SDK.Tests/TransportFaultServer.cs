using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Capsara.SDK.Tests
{
    /// <summary>
    /// A local HTTP server that fails on purpose, for the transport rows: each request it serves takes the
    /// next entry of the row's script (the last entry repeats) and answers it, or breaks the connection, as
    /// the entry says. Faults are real socket events, so the SDK meets them through its own HTTP stack.
    /// </summary>
    internal sealed class TransportFaultServer : IDisposable
    {
        /// <summary>The query string every download URL of the fake carries: the signature a caller must never see.</summary>
        internal const string SignedQuery = "sv=2024-01-01&se=2030-01-01T00%3A00%3A00Z&sig=SECRETSIGNATURE";

        private const int PauseLimitMs = 30000;
        // How long after an early answer with "early": "close" the connection closes
        private const int CloseAfterAnswerMs = 50;
        private const int Piece = 1024;

        private readonly JsonElement[] _script;
        private readonly TcpListener _listener;
        private readonly int _scriptPort;
        private readonly CancellationTokenSource _stop = new CancellationTokenSource();
        private readonly List<TcpClient> _clients = new List<TcpClient>();
        private readonly List<string> _served = new List<string>();
        private readonly object _lock = new object();
        private readonly List<string> _versions = new List<string>();
        private readonly List<string?> _keys = new List<string?>();
        private readonly List<string?> _bodyHashes = new List<string?>();
        private readonly IDictionary<string, (int Status, string Body)> _fixed;
        private readonly string? _closeAfter;

        /// <summary>Initializes a new instance of the <see cref="TransportFaultServer"/> class and starts listening.</summary>
        /// <param name="script">The row's script: an array of entries.</param>
        /// <param name="fixedAnswers">Answers outside the script, by "METHOD path", such as a login or the party keys of a send.</param>
        /// <param name="closeAfter">With a script that refuses: the request after whose answer the server stops listening.</param>
        internal TransportFaultServer(JsonElement script, IDictionary<string, (int Status, string Body)>? fixedAnswers = null, string? closeAfter = null)
        {
            _fixed = fixedAnswers ?? new Dictionary<string, (int Status, string Body)>();
            _closeAfter = closeAfter;
            if (script.ValueKind != JsonValueKind.Array || script.GetArrayLength() == 0)
            {
                throw new ArgumentException("A transport row needs a script.");
            }

            _script = script.EnumerateArray().ToArray();
            foreach (var entry in _script)
            {
                Validate(entry);
            }

            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            // A script that refuses names a port nothing listens on, unless the server itself stops listening
            _scriptPort = Refuses && closeAfter == null ? DeadPort() : Port;
            _ = Task.Run(AcceptLoopAsync);
        }

        /// <summary>The port this server listens on.</summary>
        internal int Port { get; }

        /// <summary>Gets a value indicating whether the script refuses every connection: its URLs then name a port nothing listens on.</summary>
        internal bool Refuses => FaultOf(_script[0]) == "refused";

        /// <summary>Where the requests outside the script go.</summary>
        internal string Origin => "http://127.0.0.1:" + Port.ToString(CultureInfo.InvariantCulture);

        /// <summary>Where the requests of the script go: this server, or a port that refuses them.</summary>
        internal string ScriptOrigin => "http://127.0.0.1:" + _scriptPort.ToString(CultureInfo.InvariantCulture);

        /// <summary>The signed URL of the blob the script serves.</summary>
        internal string BlobUrl => ScriptOrigin + "/container/blob.enc?" + SignedQuery;

        /// <summary>The HTTP version of the request line of each request the script answered, in order.</summary>
        internal IReadOnlyList<string> ServedVersions
        {
            get
            {
                lock (_lock)
                {
                    return _versions.ToList();
                }
            }
        }

        /// <summary>
        /// The Idempotency-Key header of each request the script answered, in order: null when absent, and the
        /// values joined by a comma when the header came more than once.
        /// </summary>
        internal IReadOnlyList<string?> ServedKeys
        {
            get
            {
                lock (_lock)
                {
                    return _keys.ToList();
                }
            }
        }

        /// <summary>
        /// The SHA-256 of the body of each request the script answered, in order, a chunked body decoded: null
        /// for a request answered before its body was read in full.
        /// </summary>
        internal IReadOnlyList<string?> ServedBodyHashes
        {
            get
            {
                lock (_lock)
                {
                    return _bodyHashes.ToList();
                }
            }
        }

        /// <summary>The requests the script answered, in order: method and path.</summary>
        internal IReadOnlyList<string> Served
        {
            get
            {
                lock (_lock)
                {
                    return _served.ToList();
                }
            }
        }

        /// <summary>A port on which nothing listens: one taken from the system and released.</summary>
        /// <returns>The port.</returns>
        internal static int DeadPort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            var port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            lock (_lock)
            {
                foreach (var client in _clients)
                {
                    try
                    {
                        client.Close();
                    }
                    catch (SocketException)
                    {
                    }
                }
            }

            _stop.Dispose();
        }

        private static string? FaultOf(JsonElement entry) =>
            entry.TryGetProperty("fault", out var fault) ? fault.GetString() : null;

        private static void Validate(JsonElement entry)
        {
            var fault = FaultOf(entry);
            if (fault == null)
            {
                if (!entry.TryGetProperty("status", out _))
                {
                    throw new ArgumentException("Unknown script entry: " + entry.GetRawText());
                }

                if (entry.TryGetProperty("headers", out var headers) && headers.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("The headers of a status entry are an object: " + entry.GetRawText());
                }

                if (entry.TryGetProperty("text", out var text) && text.ValueKind != JsonValueKind.String)
                {
                    throw new ArgumentException("The text of a status entry is a string: " + entry.GetRawText());
                }

                if (entry.TryGetProperty("early", out var early) && early.ValueKind != JsonValueKind.True && early.ValueKind != JsonValueKind.False
                    && !(early.ValueKind == JsonValueKind.String && early.GetString() == "close"))
                {
                    throw new ArgumentException("The early flag of a status entry is a boolean or \"close\": " + entry.GetRawText());
                }

                return;
            }

            switch (fault)
            {
                case "reset":
                case "close":
                case "refused":
                    return;
                case "trickle":
                    if (!entry.TryGetProperty("every", out _) || !(entry.TryGetProperty("length", out _) || entry.TryGetProperty("body", out _)))
                    {
                        throw new ArgumentException("The trickle entry needs every and length or body.");
                    }

                    return;
                case "pause":
                    if (!entry.TryGetProperty("pauseMs", out _) || !(entry.TryGetProperty("length", out _) || entry.TryGetProperty("body", out _)))
                    {
                        throw new ArgumentException("The pause entry needs pauseMs and length or body.");
                    }

                    return;
                case "drop":
                case "stall":
                    if (!entry.TryGetProperty("length", out _) || !entry.TryGetProperty("after", out _))
                    {
                        throw new ArgumentException("The " + fault + " entry needs length and after.");
                    }

                    return;
                default:
                    throw new ArgumentException("Unknown fault: " + fault);
            }
        }

        private static byte[] Head(int status, params string[] headers)
        {
            var text = new StringBuilder("HTTP/1.1 ")
                .Append(status.ToString(CultureInfo.InvariantCulture))
                .Append(status == 200 ? " OK" : " Status")
                .Append("\r\nConnection: close");
            for (var i = 0; i < headers.Length; i += 2)
            {
                text.Append("\r\n").Append(headers[i]).Append(": ").Append(headers[i + 1]);
            }

            return Encoding.ASCII.GetBytes(text.Append("\r\n\r\n").ToString());
        }

        private static async Task WriteAsync(NetworkStream stream, byte[] bytes)
        {
            await stream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
        }

        private static byte[] Filled(int size)
        {
            var bytes = new byte[size];
            for (var i = 0; i < size; i++)
            {
                bytes[i] = 0x41;
            }

            return bytes;
        }

        private static Task JsonAsync(TcpClient client, int status, string body, params string[] headers) =>
            BodyAsync(client, status, "application/json", body, headers, true);

        /// <summary>
        /// Answers with the body as it is, under the content type and any further headers (name, value pairs),
        /// then closes the connection unless told not to.
        /// </summary>
        private static async Task BodyAsync(TcpClient client, int status, string contentType, string body, string[] headers, bool close)
        {
            var stream = client.GetStream();
            var text = Encoding.UTF8.GetBytes(body);
            var head = new List<string> { "Content-Type", contentType, "Content-Length", text.Length.ToString(CultureInfo.InvariantCulture) };
            head.AddRange(headers);
            await WriteAsync(stream, Head(status, head.ToArray())).ConfigureAwait(false);
            await WriteAsync(stream, text).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
            if (close)
            {
                client.Close();
            }
        }

        /// <summary>The entry's own headers, as name, value pairs; "$blobUrl" in a value stands for the signed URL of the blob.</summary>
        private string[] HeadersOf(JsonElement entry)
        {
            var headers = new List<string>();
            if (entry.TryGetProperty("headers", out var named))
            {
                foreach (var header in named.EnumerateObject())
                {
                    headers.Add(header.Name);
                    headers.Add((header.Value.GetString() ?? string.Empty).Replace("$blobUrl", BlobUrl));
                }
            }

            return headers.ToArray();
        }

        /// <summary>Writes the body in pieces of 0x41, chunked or to the stated length.</summary>
        private static async Task WriteBodyAsync(NetworkStream stream, int length, bool chunked)
        {
            var sent = 0;
            while (sent < length)
            {
                var size = Math.Min(Piece, length - sent);
                sent += size;
                if (chunked)
                {
                    await WriteAsync(stream, Encoding.ASCII.GetBytes(size.ToString("x", CultureInfo.InvariantCulture) + "\r\n")).ConfigureAwait(false);
                    await WriteAsync(stream, Filled(size)).ConfigureAwait(false);
                    await WriteAsync(stream, Encoding.ASCII.GetBytes("\r\n")).ConfigureAwait(false);
                }
                else
                {
                    await WriteAsync(stream, Filled(size)).ConfigureAwait(false);
                }
            }

            if (chunked)
            {
                await WriteAsync(stream, Encoding.ASCII.GetBytes("0\r\n\r\n")).ConfigureAwait(false);
            }

            await stream.FlushAsync().ConfigureAwait(false);
        }

        /// <summary>Closes the connection with a reset: the pending data is dropped and the peer sees an error.</summary>
        private static void Reset(TcpClient client)
        {
            try
            {
                client.LingerState = new LingerOption(true, 0);
            }
            catch (SocketException)
            {
            }

            client.Close();
        }

        /// <summary>Reads one request: the request line, the headers and a body of Content-Length bytes, or a chunked one.</summary>
        /// <param name="stream">The connection.</param>
        /// <param name="token">Stops the read.</param>
        /// <param name="onHead">Called with the method, path, version and Idempotency-Key once the head is read, before the body is.</param>
        private static async Task<(string Method, string Path, string Version, string? Key, string BodyHash)?> ReadRequestAsync(
            NetworkStream stream,
            CancellationToken token,
            Func<string, string, string, string?, Task>? onHead = null)
        {
            string? key = null;
            var received = new List<byte>();
            var buffer = new byte[4096];
            var headEnd = -1;
            var length = 0;
            var chunked = false;
            var method = string.Empty;
            var version = string.Empty;
            var path = string.Empty;
            while (true)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, token).ConfigureAwait(false);
                if (read == 0)
                {
                    return null;
                }

                for (var i = 0; i < read; i++)
                {
                    received.Add(buffer[i]);
                }

                if (headEnd < 0)
                {
                    headEnd = IndexOfHeadEnd(received);
                    if (headEnd < 0)
                    {
                        continue;
                    }

                    var head = Encoding.GetEncoding("ISO-8859-1").GetString(received.Take(headEnd - 4).ToArray());
                    var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
                    var first = lines[0].Split(' ');
                    method = first[0];
                    version = first.Length > 2 ? first[2] : string.Empty;
                    var target = first.Length > 1 ? first[1] : string.Empty;
                    var query = target.IndexOf('?');
                    path = query < 0 ? target : target.Substring(0, query);
                    foreach (var line in lines.Skip(1))
                    {
                        var colon = line.IndexOf(':');
                        var name = line.Substring(0, colon).Trim().ToLowerInvariant();
                        var value = line.Substring(colon + 1).Trim();
                        if (name == "upgrade")
                        {
                            // A request that asks to switch protocols is not plain HTTP/1.1
                            version = version + " Upgrade: " + value;
                        }

                        if (name == "idempotency-key")
                        {
                            key = key == null ? value : key + "," + value;
                        }

                        if (name == "content-length")
                        {
                            length = int.Parse(value, CultureInfo.InvariantCulture);
                        }

                        if (name == "transfer-encoding" && value.ToLowerInvariant().Contains("chunked"))
                        {
                            chunked = true;
                        }
                    }

                    if (onHead != null)
                    {
                        await onHead(method, path, version, key).ConfigureAwait(false);
                    }
                }

                var bodySize = received.Count - headEnd;
                // A chunked request body ends with an empty chunk
                var complete = chunked ? EndsWithEmptyChunk(received) : bodySize >= length;
                if (complete)
                {
                    var body = received.Skip(headEnd).ToArray();
                    return (method, path, version, key, Sha256Hex(chunked ? Dechunk(body) : body));
                }
            }
        }

        /// <summary>A chunked body decoded: the chunks' bytes without their sizes.</summary>
        private static byte[] Dechunk(byte[] raw)
        {
            var output = new List<byte>();
            var at = 0;
            while (at < raw.Length)
            {
                var lineEnd = at;
                while (lineEnd + 1 < raw.Length && !(raw[lineEnd] == '\r' && raw[lineEnd + 1] == '\n'))
                {
                    lineEnd++;
                }

                if (lineEnd + 1 >= raw.Length)
                {
                    break;
                }

                var sizeText = Encoding.ASCII.GetString(raw, at, lineEnd - at).Split(';')[0].Trim();
                if (!int.TryParse(sizeText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size) || size <= 0 || lineEnd + 2 + size > raw.Length)
                {
                    break;
                }

                output.AddRange(raw.Skip(lineEnd + 2).Take(size));
                at = lineEnd + 2 + size + 2;
            }

            return output.ToArray();
        }

        private static string Sha256Hex(byte[] bytes)
        {
            using var sha = System.Security.Cryptography.SHA256.Create();
            return string.Concat(sha.ComputeHash(bytes).Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
        }

        private static int IndexOfHeadEnd(List<byte> bytes)
        {
            for (var i = 3; i < bytes.Count; i++)
            {
                if (bytes[i - 3] == '\r' && bytes[i - 2] == '\n' && bytes[i - 1] == '\r' && bytes[i] == '\n')
                {
                    return i + 1;
                }
            }

            return -1;
        }

        private static bool EndsWithEmptyChunk(List<byte> bytes)
        {
            var end = Encoding.ASCII.GetBytes("0\r\n\r\n");
            if (bytes.Count < end.Length)
            {
                return false;
            }

            for (var i = 0; i < end.Length; i++)
            {
                if (bytes[bytes.Count - end.Length + i] != end[i])
                {
                    return false;
                }
            }

            return true;
        }

        private async Task AcceptLoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is ObjectDisposedException || ex is SocketException || ex is InvalidOperationException)
                {
                    return;
                }

                lock (_lock)
                {
                    _clients.Add(client);
                }

                _ = Task.Run(() => ServeAsync(client));
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            try
            {
                // An early entry is answered as soon as the head is read; the body is still read to its end
                var answeredEarly = false;
                var request = await ReadRequestAsync(client.GetStream(), _stop.Token, async (method, path, version, key) =>
                {
                    var entry = EarlyEntryFor(method, path, version, key);
                    if (entry.HasValue)
                    {
                        answeredEarly = true;
                        await AnswerAsync(client, entry.Value, false).ConfigureAwait(false);
                        if (entry.Value.GetProperty("early").ValueKind == JsonValueKind.String)
                        {
                            // "close": the server ends its side after the answer, as after an answer with
                            // Connection: close, reads no more of the body, and closes the connection shortly
                            // after; what the client still sends then is refused (a reset)
                            client.Client.Shutdown(SocketShutdown.Send);
                            await Task.Delay(CloseAfterAnswerMs).ConfigureAwait(false);
                            client.Close();
                            throw new IOException("closed after the early answer");
                        }
                    }
                }).ConfigureAwait(false);
                if (request == null || answeredEarly)
                {
                    client.Close();
                    return;
                }

                var (method, path, version, key, bodyHash) = request.Value;

                // A fixed answer the row's call needs, which wins over the default download answer below
                if (_fixed.TryGetValue(method + " " + path, out var answer))
                {
                    // "$blobUrl" stands for the signed URL of the blob the script serves
                    await JsonAsync(client, answer.Status, answer.Body.Replace("\"$blobUrl\"", JsonSerializer.Serialize(BlobUrl))).ConfigureAwait(false);
                    if (Refuses && _closeAfter == method + " " + path)
                    {
                        // The request under test comes next, on a port nothing accepts any more
                        _listener.Stop();
                    }

                    return;
                }

                // The download URL is not part of the script: it always names the blob the script serves
                if (method == "GET" && System.Text.RegularExpressions.Regex.IsMatch(path, "^/api/capsas/[^/]+/files/[^/]+/download$"))
                {
                    var body = JsonSerializer.Serialize(new Dictionary<string, string>
                    {
                        ["downloadUrl"] = BlobUrl,
                        ["expiresAt"] = "2030-01-01T00:00:00.000Z",
                    });
                    await JsonAsync(client, 200, body).ConfigureAwait(false);
                    return;
                }

                // Closing a client logs it out; that is not part of the script either
                if (method == "POST" && path == "/api/auth/logout")
                {
                    await JsonAsync(client, 200, "{}").ConfigureAwait(false);
                    return;
                }

                JsonElement entry;
                lock (_lock)
                {
                    entry = _script[Math.Min(_served.Count, _script.Length - 1)];
                    _served.Add(method + " " + path);
                    _versions.Add(version);
                    _keys.Add(key);
                    _bodyHashes.Add(bodyHash);
                }

                if (Refuses)
                {
                    // Only the requests outside the script reach this server when the script refuses
                    client.Close();
                    return;
                }

                await AnswerAsync(client, entry).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException || ex is SocketException || ex is ObjectDisposedException || ex is OperationCanceledException || ex is InvalidOperationException)
            {
                // The client went away: nothing more to serve
                client.Close();
            }
        }

        /// <summary>
        /// When the next script entry answers early and the request is one the script serves, takes that entry
        /// and returns it; otherwise null, and nothing is taken.
        /// </summary>
        private JsonElement? EarlyEntryFor(string method, string path, string version, string? key)
        {
            if (Refuses || _fixed.ContainsKey(method + " " + path) || (method == "POST" && path == "/api/auth/logout")
                || (method == "GET" && System.Text.RegularExpressions.Regex.IsMatch(path, "^/api/capsas/[^/]+/files/[^/]+/download$")))
            {
                return null;
            }

            lock (_lock)
            {
                var entry = _script[Math.Min(_served.Count, _script.Length - 1)];
                if (!(entry.TryGetProperty("early", out var early) && (early.ValueKind == JsonValueKind.True || early.ValueKind == JsonValueKind.String)))
                {
                    return null;
                }

                _served.Add(method + " " + path);
                _versions.Add(version);
                _keys.Add(key);
                _bodyHashes.Add(null);
                return entry;
            }
        }

        private async Task AnswerAsync(TcpClient client, JsonElement entry, bool close = true)
        {
            var stream = client.GetStream();
            switch (FaultOf(entry))
            {
                case null:
                    var status = entry.GetProperty("status").GetInt32();
                    var extra = HeadersOf(entry);
                    if (entry.TryGetProperty("text", out var raw))
                    {
                        // A body that is not JSON, such as the HTML page of a proxy or a gateway
                        await BodyAsync(client, status, "text/html", raw.GetString() ?? string.Empty, extra, close).ConfigureAwait(false);
                        return;
                    }

                    if (entry.TryGetProperty("body", out var body))
                    {
                        await BodyAsync(client, status, "application/json", body.GetRawText(), extra, close).ConfigureAwait(false);
                        return;
                    }

                    var length = entry.TryGetProperty("length", out var stated) ? stated.GetInt32() : 0;
                    var chunked = entry.TryGetProperty("chunked", out var flag) && flag.GetBoolean();
                    var framing = new List<string>(chunked
                        ? new[] { "Transfer-Encoding", "chunked" }
                        : new[] { "Content-Length", length.ToString(CultureInfo.InvariantCulture) });
                    framing.AddRange(extra);
                    await WriteAsync(stream, Head(status, framing.ToArray())).ConfigureAwait(false);
                    await WriteBodyAsync(stream, length, chunked).ConfigureAwait(false);
                    if (close)
                    {
                        client.Close();
                    }

                    return;
                case "reset":
                    Reset(client);
                    return;
                case "close":
                    client.Close();
                    return;
                case "drop":
                    await WriteAsync(stream, Head(200, "Content-Length", entry.GetProperty("length").GetInt32().ToString(CultureInfo.InvariantCulture))).ConfigureAwait(false);
                    await WriteAsync(stream, Filled(entry.GetProperty("after").GetInt32())).ConfigureAwait(false);
                    await stream.FlushAsync().ConfigureAwait(false);

                    // The body breaks off: the connection is closed, not reset, after `after` bytes. A reset can
                    // discard bytes the client has not read yet, and a client that read none would see no answer
                    client.Client.Shutdown(SocketShutdown.Send);
                    client.Close();
                    return;
                case "trickle":
                    // The body in four pieces, one every `every` ms: slow as a whole, never idle for long
                    var bytes = entry.TryGetProperty("body", out var json) ? Encoding.UTF8.GetBytes(json.GetRawText()) : Filled(entry.GetProperty("length").GetInt32());
                    await WriteAsync(stream, Head(200, "Content-Type", "application/json", "Content-Length", bytes.Length.ToString(CultureInfo.InvariantCulture))).ConfigureAwait(false);
                    var piece = (bytes.Length + 3) / 4;
                    for (var offset = 0; offset < bytes.Length; offset += piece)
                    {
                        var size = Math.Min(piece, bytes.Length - offset);
                        await stream.WriteAsync(bytes, offset, size).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                        if (offset + piece < bytes.Length)
                        {
                            await Task.Delay(entry.GetProperty("every").GetInt32()).ConfigureAwait(false);
                        }
                    }

                    client.Close();
                    return;
                case "pause":
                    {
                        // Half the body, then nothing for `pauseMs`, then the rest: only a timeout that also
                        // bounds each wait inside the body abandons it
                        var whole = entry.TryGetProperty("body", out var pausedBody) ? Encoding.UTF8.GetBytes(pausedBody.GetRawText()) : Filled(entry.GetProperty("length").GetInt32());
                        var half = whole.Length / 2;
                        await WriteAsync(stream, Head(200, "Content-Type", "application/json", "Content-Length", whole.Length.ToString(CultureInfo.InvariantCulture))).ConfigureAwait(false);
                        await stream.WriteAsync(whole, 0, half).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                        await Task.Delay(entry.GetProperty("pauseMs").GetInt32()).ConfigureAwait(false);
                        try
                        {
                            await stream.WriteAsync(whole, half, whole.Length - half).ConfigureAwait(false);
                            await stream.FlushAsync().ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException)
                        {
                            // The client gave up
                        }

                        client.Close();
                        return;
                    }

                case "stall":
                    await WriteAsync(stream, Head(200, "Content-Length", entry.GetProperty("length").GetInt32().ToString(CultureInfo.InvariantCulture))).ConfigureAwait(false);
                    await WriteAsync(stream, Filled(entry.GetProperty("after").GetInt32())).ConfigureAwait(false);
                    await stream.FlushAsync().ConfigureAwait(false);

                    // Nothing more is sent: the connection stays open until the client gives up
                    using (var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
                    {
                        limit.CancelAfter(PauseLimitMs);
                        try
                        {
                            await stream.ReadAsync(new byte[1], 0, 1, limit.Token).ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is IOException || ex is OperationCanceledException || ex is ObjectDisposedException)
                        {
                        }
                    }

                    client.Close();
                    return;
                default:
                    throw new InvalidOperationException("Unknown fault: " + FaultOf(entry));
            }
        }
    }
}
