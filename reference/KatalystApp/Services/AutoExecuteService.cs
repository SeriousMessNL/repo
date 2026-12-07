using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace KatalystApp.Services;

public sealed class AutoExecuteService : IDisposable
{
    private static readonly string[] SupportedExtensions = { ".lua", ".luau", ".txt" };

    private FileSystemWatcher? _watcher;
    private readonly Func<bool> _isAttached;
    private readonly Func<bool> _isEnabled;
    private readonly Action<string, string> _log;

    public event Action? FolderChanged;

    public AutoExecuteService(Func<bool> isAttached, Func<bool> isEnabled, Action<string, string> log)
    {
        _isAttached = isAttached;
        _isEnabled = isEnabled;
        _log = log;
        Directory.CreateDirectory(SettingsService.AutoExecDir);
        StartWatcher();
    }

    public IReadOnlyList<string> GetAutoExecFiles()
    {
        try
        {
            Directory.CreateDirectory(SettingsService.AutoExecDir);
            return Directory.GetFiles(SettingsService.AutoExecDir)
                .Where(f => SupportedExtensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    public void RunAll()
    {
        if (!_isEnabled() || !_isAttached())
            return;

        var files = GetAutoExecFiles();
        foreach (var file in files)
        {
            ExecuteFile(file);
        }
    }

    private void ExecuteFile(string path)
    {
        try
        {
            string code = ReadFileWithRetry(path);
            if (string.IsNullOrWhiteSpace(code))
                return;

            if (IpcClient.SendPayload(code, out string err))
            {
                _log("Info", $"[AutoExec] Executed {Path.GetFileName(path)}");
            }
            else
            {
                _log("Warn", $"[AutoExec] Failed {Path.GetFileName(path)}: {err}");
            }
        }
        catch (Exception ex)
        {
            _log("Error", $"[AutoExec] Error reading {Path.GetFileName(path)}: {ex.Message}");
        }
    }

    private static string ReadFileWithRetry(string path)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs);
                return sr.ReadToEnd();
            }
            catch (IOException)
            {
                Thread.Sleep(60);
            }
        }
        return File.ReadAllText(path);
    }

    private void StartWatcher()
    {
        _watcher = new FileSystemWatcher(SettingsService.AutoExecDir)
        {
            IncludeSubdirectories = false,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
            EnableRaisingEvents = true
        };

        _watcher.Created += OnFileEvent;
        _watcher.Renamed += OnFileEvent;
        _watcher.Deleted += (_, _) => FolderChanged?.Invoke();
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e)
    {
        FolderChanged?.Invoke();

        if (!SupportedExtensions.Contains(Path.GetExtension(e.FullPath), StringComparer.OrdinalIgnoreCase))
            return;

        if (!_isEnabled() || !_isAttached())
            return;

        Task.Run(async () =>
        {
            await Task.Delay(120);
            ExecuteFile(e.FullPath);
        });
    }

    public void Dispose()
    {
        _watcher?.Dispose();
    }
}
