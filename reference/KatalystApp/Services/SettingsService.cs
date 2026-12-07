using System;
using System.IO;
using System.Text.Json;

namespace KatalystApp.Services;

public sealed class AppSettings
{
    public bool AutoAttach { get; set; } = false;
    public bool AutoExecute { get; set; } = true;
    public bool RakNetEnabled { get; set; } = false;
    public bool RedirectOutput { get; set; } = true;
}

public static class SettingsService
{
    public static string KatalystLocalDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Katalyst");

    public static string SettingsPath => Path.Combine(KatalystLocalDir, "settings.json");

    public static string TokenPath => Path.Combine(KatalystLocalDir, "port.token");

    public static string AutoExecDir =>
        Path.Combine(KatalystLocalDir, "autoexec");

    public static string ScriptsDir =>
        Path.Combine(KatalystLocalDir, "scripts");

    public static AppSettings Load()
    {
        try
        {
            Directory.CreateDirectory(KatalystLocalDir);
            Directory.CreateDirectory(AutoExecDir);
            Directory.CreateDirectory(ScriptsDir);

            if (!File.Exists(SettingsPath))
            {
                var defaults = new AppSettings();
                Save(defaults);
                return defaults;
            }

            var json = File.ReadAllText(SettingsPath);
            return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
        }
        catch
        {
            return new AppSettings();
        }
    }

    public static void Save(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(KatalystLocalDir);
            var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = false });
            File.WriteAllText(SettingsPath, json);
        }
        catch
        {
        }
    }
}
