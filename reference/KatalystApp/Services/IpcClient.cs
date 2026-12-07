using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace KatalystApp.Services;

public sealed class IpcClient : IDisposable
{
    private const string Host = "127.0.0.1";
    private const int ExecPort = 6969;
    private const int OutputPort = 6970;

    private CancellationTokenSource? _outputCts;
    private Task? _outputTask;

    public event Action<string, string>? OutputReceived;
    public event Action<bool>? ConnectionStateChanged;

    public bool IsConnected { get; private set; }

    public static byte[]? ReadToken()
    {
        try
        {
            if (!File.Exists(SettingsService.TokenPath))
                return null;

            var text = File.ReadAllText(SettingsService.TokenPath, Encoding.ASCII).Trim();
            if (text.Length != 32)
                return null;

            return Encoding.ASCII.GetBytes(text);
        }
        catch
        {
            return null;
        }
    }

    public static bool IsServerReachable()
    {
        if (ReadToken() is null)
            return false;

        try
        {
            using var tcp = new TcpClient();
            var ar = tcp.BeginConnect(Host, ExecPort, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(250))
                return false;
            tcp.EndConnect(ar);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool SendPayload(string payload, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrEmpty(payload))
        {
            error = "Payload is empty.";
            return false;
        }

        byte[]? token = ReadToken();
        if (token is null)
        {
            error = "Session token not found. Attach to Roblox first.";
            return false;
        }

        byte[] data = Encoding.UTF8.GetBytes(payload);
        if (data.Length > 8 * 1024 * 1024)
        {
            error = "Script exceeds 8 MB limit.";
            return false;
        }

        try
        {
            using var tcp = new TcpClient();
            tcp.ReceiveTimeout = 3000;
            tcp.SendTimeout = 3000;
            tcp.Connect(Host, ExecPort);

            using var stream = tcp.GetStream();
            stream.Write(token, 0, token.Length);

            Span<byte> lenBuf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)data.Length);
            stream.Write(lenBuf);
            stream.Write(data, 0, data.Length);
            stream.Flush();
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool SendConfig(string key, bool enabled, out string error)
    {
        return SendPayload($"__KATALYST_CFG__:{key}={(enabled ? "1" : "0")}", out error);
    }

    public void StartOutputStream()
    {
        if (_outputTask is not null && !_outputTask.IsCompleted)
            return;

        _outputCts = new CancellationTokenSource();
        var ct = _outputCts.Token;
        _outputTask = Task.Run(() => OutputLoopAsync(ct), ct);
    }

    private async Task OutputLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                byte[]? token = ReadToken();
                if (token is null)
                {
                    SetConnected(false);
                    await Task.Delay(500, ct);
                    continue;
                }

                using var tcp = new TcpClient();
                await tcp.ConnectAsync(Host, OutputPort, ct);
                using var stream = tcp.GetStream();
                await stream.WriteAsync(token, ct);
                await stream.FlushAsync(ct);

                SetConnected(true);

                using var reader = new StreamReader(stream, Encoding.UTF8);
                while (!ct.IsCancellationRequested)
                {
                    string? line = await reader.ReadLineAsync(ct);
                    if (line is null)
                        break;

                    int sep = line.IndexOf('|');
                    if (sep <= 0)
                        continue;

                    string level = line[..sep];
                    string rawMsg = line[(sep + 1)..];
                    string msg = UnescapeMessage(rawMsg);
                    OutputReceived?.Invoke(level, msg);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                SetConnected(false);
                try
                {
                    await Task.Delay(600, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }

        SetConnected(false);
    }

    private void SetConnected(bool value)
    {
        if (IsConnected == value)
            return;
        IsConnected = value;
        ConnectionStateChanged?.Invoke(value);
    }

    private static string UnescapeMessage(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 1 < raw.Length)
            {
                char next = raw[i + 1];
                if (next == 'n')
                {
                    sb.Append('\n');
                    i++;
                    continue;
                }
                if (next == 'r')
                {
                    sb.Append('\r');
                    i++;
                    continue;
                }
                if (next == '\\')
                {
                    sb.Append('\\');
                    i++;
                    continue;
                }
            }
            sb.Append(raw[i]);
        }
        return sb.ToString();
    }

    public void Dispose()
    {
        _outputCts?.Cancel();
        _outputCts?.Dispose();
    }
}
