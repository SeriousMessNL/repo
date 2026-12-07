using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using KatalystApp.Services;
using Microsoft.Win32;

namespace KatalystApp;

public partial class MainWindow : Window
{
    private sealed class EditorTab
    {
        public string Title { get; set; } = "Script";
        public string Content { get; set; } = "";
        public string? FilePath { get; set; }
    }

    private readonly AppSettings _settings;
    private readonly IpcClient _ipc;
    private readonly AutoExecuteService _autoExec;
    private readonly DispatcherTimer _attachTimer;
    private readonly List<EditorTab> _tabs = new();
    private readonly HashSet<int> _injectedPids = new();

    private bool _suppressUiEvents;
    private bool _isAttached;
    private bool _autoAttachBusy;
    private int? _attachedPid;

    private double _caretCurrentX;
    private double _caretCurrentY;
    private double _caretTargetX;
    private double _caretTargetY;
    private double _lineCurrentY;
    private bool _caretInitialized;
    private DateTime _lastKeyTime = DateTime.UtcNow;

    public MainWindow()
    {
        InitializeComponent();

        _settings = SettingsService.Load();
        _ipc = new IpcClient();
        _ipc.OutputReceived += OnRemoteOutput;
        _ipc.ConnectionStateChanged += OnOutputStreamConnectionChanged;
        _ipc.StartOutputStream();

        _autoExec = new AutoExecuteService(
            isAttached: () => _isAttached,
            isEnabled: () => _settings.AutoExecute,
            log: AppendConsole);
        _autoExec.FolderChanged += () => Dispatcher.InvokeAsync(RefreshAutoExecList);

        ApplySettingsToUi();
        RefreshAutoExecList();

        _tabs.Add(new EditorTab
        {
            Title = "Script 1",
            Content = "-- Katalyst Ready\nprint(\"Hello from Katalyst!\")\n"
        });
        RefreshTabs(0);
        UpdateLineNumbers();

        _attachTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(1200)
        };
        _attachTimer.Tick += AttachTimer_Tick;
        _attachTimer.Start();

        AppendConsole("Info", $"LocalAppData autoexec folder: {SettingsService.AutoExecDir}");
        CompositionTarget.Rendering += OnRenderFrame;
        Closed += (_, _) =>
        {
            CompositionTarget.Rendering -= OnRenderFrame;
            _attachTimer.Stop();
            _autoExec.Dispose();
            _ipc.Dispose();
        };
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        RootFrame.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
        RootScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.97, 1.0, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
        RootScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.97, 1.0, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
    }

    private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            Maximize_Click(sender, e);
            return;
        }
        if (e.LeftButton == MouseButtonState.Pressed)
            DragMove();
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void ApplySettingsToUi()
    {
        _suppressUiEvents = true;
        HeaderAutoAttachToggle.IsChecked = _settings.AutoAttach;
        SidebarAutoAttachToggle.IsChecked = _settings.AutoAttach;
        AutoExecToggle.IsChecked = _settings.AutoExecute;
        RakNetToggle.IsChecked = _settings.RakNetEnabled;
        RedirectOutputToggle.IsChecked = _settings.RedirectOutput;
        _suppressUiEvents = false;
    }

    private async void AttachTimer_Tick(object? sender, EventArgs e)
    {
        var proc = InjectorService.FindRobloxProcess();
        bool reachable = proc is not null && IpcClient.IsServerReachable();

        if (reachable && proc is not null)
        {
            if (!_isAttached || _attachedPid != proc.Id)
            {
                SetAttachedState(true, proc.Id);
                SyncSettingsToModule();
                if (_settings.AutoExecute)
                {
                    await Task.Delay(350);
                    _autoExec.RunAll();
                }
            }
            return;
        }

        if (_isAttached)
        {
            SetAttachedState(false, null);
        }

        if (_settings.AutoAttach && proc is not null && !_autoAttachBusy && !_injectedPids.Contains(proc.Id))
        {
            await TryAttachAsync(proc, silentIfMissing: true);
        }
    }

    private void SetAttachedState(bool attached, int? pid)
    {
        _isAttached = attached;
        _attachedPid = pid;

        if (attached && pid.HasValue)
        {
            StatusDot.Fill = (Brush)FindResource("StatusGreen");
            StatusText.Text = $"Attached (PID: {pid.Value})";
            AttachButton.Content = "Attached";
            PulseStatusDot();
        }
        else
        {
            StatusDot.Fill = (Brush)FindResource("StatusRed");
            StatusText.Text = "Detached";
            AttachButton.Content = "Attach";
        }
    }

    private void PulseStatusDot()
    {
        var anim = new DoubleAnimation(1.0, 1.45, TimeSpan.FromMilliseconds(220))
        {
            AutoReverse = true,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        StatusDotScale.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
        StatusDotScale.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
    }

    private async void AttachButton_Click(object sender, RoutedEventArgs e)
    {
        var proc = InjectorService.FindRobloxProcess();
        if (proc is null)
        {
            AppendConsole("Warn", "RobloxPlayerBeta.exe is not running.");
            return;
        }

        if (_isAttached && IpcClient.IsServerReachable())
        {
            AppendConsole("Info", $"Already attached to PID {proc.Id}.");
            return;
        }

        await TryAttachAsync(proc, silentIfMissing: false);
    }

    private async Task TryAttachAsync(Process proc, bool silentIfMissing)
    {
        _autoAttachBusy = true;
        try
        {
            string? dllPath = InjectorService.FindModuleDll();
            if (dllPath is null)
            {
                if (!silentIfMissing)
                    AppendConsole("Error", "Module.dll not found. Build Katalyst.sln or place Module.dll next to KatalystApp.exe.");
                return;
            }

            StatusDot.Fill = (Brush)FindResource("StatusAmber");
            StatusText.Text = $"Attaching ({proc.Id})...";
            PulseStatusDot();
            AppendConsole("Info", $"Injecting {Path.GetFileName(dllPath)} into RobloxPlayerBeta.exe (PID {proc.Id})...");

            string injectError = string.Empty;
            bool ok = await Task.Run(() => InjectorService.Inject(proc.Id, dllPath, out injectError));
            if (!ok)
            {
                SetAttachedState(false, null);
                AppendConsole("Error", $"Attach failed: {injectError}");
                return;
            }

            _injectedPids.Add(proc.Id);

            for (int i = 0; i < 20; i++)
            {
                if (IpcClient.IsServerReachable())
                {
                    SetAttachedState(true, proc.Id);
                    SyncSettingsToModule();
                    AppendConsole("Info", $"Attached to Roblox (PID {proc.Id}).");
                    if (_settings.AutoExecute)
                    {
                        await Task.Delay(350);
                        _autoExec.RunAll();
                    }
                    return;
                }
                await Task.Delay(200);
            }

            SetAttachedState(false, null);
            AppendConsole("Warn", "DLL injected, waiting for module initialization (check Logs.log next to Module.dll).");
        }
        finally
        {
            _autoAttachBusy = false;
        }
    }

    private void SyncSettingsToModule()
    {
        if (!_isAttached)
            return;

        IpcClient.SendConfig("raknet", _settings.RakNetEnabled, out _);
        IpcClient.SendConfig("redirect_output", _settings.RedirectOutput, out _);
    }

    private void AutoAttach_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents)
            return;

        bool enabled = (sender as CheckBox)?.IsChecked == true;
        _settings.AutoAttach = enabled;

        _suppressUiEvents = true;
        HeaderAutoAttachToggle.IsChecked = enabled;
        SidebarAutoAttachToggle.IsChecked = enabled;
        _suppressUiEvents = false;

        SettingsService.Save(_settings);
        AppendConsole("Info", $"Auto Attach {(enabled ? "enabled" : "disabled")}.");
    }

    private void AutoExec_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents)
            return;

        _settings.AutoExecute = AutoExecToggle.IsChecked == true;
        SettingsService.Save(_settings);
        AppendConsole("Info", $"Auto Execute {(_settings.AutoExecute ? "enabled" : "disabled")}.");
    }

    private void RakNet_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents)
            return;

        _settings.RakNetEnabled = RakNetToggle.IsChecked == true;
        SettingsService.Save(_settings);

        if (_isAttached)
            IpcClient.SendConfig("raknet", _settings.RakNetEnabled, out _);

        AppendConsole("Info", $"RakNet library {(_settings.RakNetEnabled ? "enabled" : "disabled")}.");
    }

    private void RedirectOutput_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents)
            return;

        _settings.RedirectOutput = RedirectOutputToggle.IsChecked == true;
        SettingsService.Save(_settings);

        if (_isAttached)
            IpcClient.SendConfig("redirect_output", _settings.RedirectOutput, out _);

        AppendConsole("Info", $"Redirect Output {(_settings.RedirectOutput ? "enabled" : "disabled")}.");
    }

    private void OnRemoteOutput(string level, string message)
    {
        if (!_settings.RedirectOutput)
            return;

        Dispatcher.InvokeAsync(() => AppendConsole(level, message));
    }

    private void OnOutputStreamConnectionChanged(bool connected)
    {
        Dispatcher.InvokeAsync(() =>
        {
            OutputStreamLabel.Text = connected
                ? "  •  Roblox Output Connected"
                : "  •  Waiting for Roblox Output";
        });
    }

    private void AppendConsole(string level, string message)
    {
        Dispatcher.VerifyAccess();

        Brush color = level switch
        {
            "Error" => ColorBrush("#F87171"),
            "Warn" => ColorBrush("#FBBF24"),
            "Info" => ColorBrush("#38BDF8"),
            _ => ColorBrush("#F0F3FA")
        };

        var p = new Paragraph { Margin = new Thickness(0, 1.5, 0, 1.5) };
        p.Inlines.Add(new Run($"[{DateTime.Now:HH:mm:ss}] [{level}] ")
        {
            Foreground = ColorBrush("#64708D")
        });
        p.Inlines.Add(new Run(message) { Foreground = color });

        ConsoleBox.Document.Blocks.Add(p);

        if (ConsoleBox.Document.Blocks.Count > 1000)
            ConsoleBox.Document.Blocks.Remove(ConsoleBox.Document.Blocks.FirstBlock);

        if (AutoScrollCheck.IsChecked == true)
            ConsoleBox.ScrollToEnd();
    }

    private static SolidColorBrush ColorBrush(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));

    private void RefreshAutoExecList()
    {
        AutoExecList.Items.Clear();
        foreach (var path in _autoExec.GetAutoExecFiles())
        {
            AutoExecList.Items.Add(Path.GetFileName(path));
        }
    }

    private void RefreshAutoExec_Click(object sender, RoutedEventArgs e) => RefreshAutoExecList();

    private void OpenAutoExec_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(SettingsService.AutoExecDir);
        Process.Start(new ProcessStartInfo("explorer.exe", SettingsService.AutoExecDir) { UseShellExecute = true });
    }

    private void RunAutoExec_Click(object sender, RoutedEventArgs e)
    {
        if (!_isAttached)
        {
            AppendConsole("Warn", "Attach to Roblox before running Auto Execute scripts.");
            return;
        }
        _autoExec.RunAll();
    }

    private void AutoExecList_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (AutoExecList.SelectedItem is not string fileName)
            return;

        string fullPath = Path.Combine(SettingsService.AutoExecDir, fileName);
        if (!File.Exists(fullPath))
            return;

        _tabs.Add(new EditorTab
        {
            Title = fileName,
            Content = File.ReadAllText(fullPath),
            FilePath = fullPath
        });
        RefreshTabs(_tabs.Count - 1);
    }

    private void RefreshTabs(int selectIndex)
    {
        _suppressUiEvents = true;
        TabsList.Items.Clear();
        foreach (var tab in _tabs)
            TabsList.Items.Add(tab.Title);

        if (_tabs.Count > 0)
        {
            int idx = Math.Clamp(selectIndex, 0, _tabs.Count - 1);
            TabsList.SelectedIndex = idx;
            EditorBox.Text = _tabs[idx].Content;
            AnimateEditorSwap();
            UpdateLineNumbers();
        }
        _suppressUiEvents = false;
    }

    private void TabsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressUiEvents || TabsList.SelectedIndex < 0 || TabsList.SelectedIndex >= _tabs.Count)
            return;

        _suppressUiEvents = true;
        EditorBox.Text = _tabs[TabsList.SelectedIndex].Content;
        AnimateEditorSwap();
        UpdateLineNumbers();
        _suppressUiEvents = false;
    }

    private void AnimateEditorSwap()
    {
        EditorBox.BeginAnimation(OpacityProperty, new DoubleAnimation(0.35, 1.0, TimeSpan.FromMilliseconds(160))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        });
    }

    private void EditorBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_suppressUiEvents && TabsList.SelectedIndex >= 0 && TabsList.SelectedIndex < _tabs.Count)
            _tabs[TabsList.SelectedIndex].Content = EditorBox.Text;

        TriggerTypingPulse();
        UpdateLineNumbers();
        UpdateCaretTarget();
    }

    private void EditorBox_SelectionChanged(object sender, RoutedEventArgs e)
    {
        _lastKeyTime = DateTime.UtcNow;
        UpdateCaretTarget();
    }

    private void EditorBox_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        LineNumbersText.Margin = new Thickness(0, -e.VerticalOffset, 0, 0);
        UpdateCaretTarget();
    }

    private void EditorBox_GotFocus(object sender, RoutedEventArgs e)
    {
        _lastKeyTime = DateTime.UtcNow;
        UpdateCaretTarget();
        SmoothCaret.Visibility = Visibility.Visible;
        LineHighlight.Visibility = Visibility.Visible;
    }

    private void EditorBox_LostFocus(object sender, RoutedEventArgs e)
    {
        SmoothCaret.Visibility = Visibility.Collapsed;
        LineHighlight.Visibility = Visibility.Collapsed;
    }

    private void TriggerTypingPulse()
    {
        _lastKeyTime = DateTime.UtcNow;
        var pulse = new DoubleAnimation(1.32, 1.0, TimeSpan.FromMilliseconds(140))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        CaretPulseScale.BeginAnimation(ScaleTransform.ScaleYProperty, pulse);
    }

    private void UpdateLineNumbers()
    {
        int lines = 1;
        string txt = EditorBox.Text;
        for (int i = 0; i < txt.Length; i++)
        {
            if (txt[i] == '\n')
                lines++;
        }

        var sb = new StringBuilder(lines * 4);
        for (int i = 1; i <= lines; i++)
        {
            if (i > 1)
                sb.Append('\n');
            sb.Append(i);
        }
        LineNumbersText.Text = sb.ToString();
    }

    private void UpdateCaretTarget()
    {
        if (!EditorBox.IsLoaded)
            return;

        try
        {
            int idx = Math.Clamp(EditorBox.CaretIndex, 0, EditorBox.Text.Length);
            Rect rect = EditorBox.GetRectFromCharacterIndex(idx, false);
            if (rect.IsEmpty || double.IsNaN(rect.Left) || double.IsNaN(rect.Top))
                return;

            _caretTargetX = rect.Left;
            _caretTargetY = rect.Top;
            if (rect.Height > 4)
            {
                SmoothCaret.Height = rect.Height;
                LineHighlight.Height = rect.Height + 2;
            }
            LineHighlight.Width = Math.Max(0, EditorOverlayCanvas.ActualWidth - 16);

            if (!_caretInitialized)
            {
                _caretCurrentX = _caretTargetX;
                _caretCurrentY = _caretTargetY;
                _lineCurrentY = _caretTargetY;
                _caretInitialized = true;
            }
        }
        catch
        {
        }
    }

    private void OnRenderFrame(object? sender, EventArgs e)
    {
        if (!_caretInitialized || SmoothCaret.Visibility != Visibility.Visible)
            return;

        const double speed = 0.36;
        _caretCurrentX += (_caretTargetX - _caretCurrentX) * speed;
        _caretCurrentY += (_caretTargetY - _caretCurrentY) * speed;
        _lineCurrentY += (_caretTargetY - _lineCurrentY) * 0.26;

        Canvas.SetLeft(SmoothCaret, _caretCurrentX);
        Canvas.SetTop(SmoothCaret, _caretCurrentY);
        Canvas.SetLeft(LineHighlight, 6);
        Canvas.SetTop(LineHighlight, _lineCurrentY - 1);

        double idleMs = (DateTime.UtcNow - _lastKeyTime).TotalMilliseconds;
        if (idleMs < 450)
        {
            SmoothCaret.Opacity = 1.0;
        }
        else
        {
            double wave = 0.5 + 0.5 * Math.Cos((idleMs - 450) * 0.006);
            SmoothCaret.Opacity = 0.2 + 0.8 * wave;
        }
    }

    private void EditorBox_PreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        if (string.IsNullOrEmpty(e.Text) || e.Text.Length != 1)
            return;

        char ch = e.Text[0];
        string? closing = ch switch
        {
            '(' => ")",
            '[' => "]",
            '{' => "}",
            '"' => "\"",
            '\'' => "'",
            _ => null
        };

        int caret = EditorBox.CaretIndex;
        string text = EditorBox.Text;

        if ((ch == ')' || ch == ']' || ch == '}' || ch == '"' || ch == '\'') &&
            EditorBox.SelectionLength == 0 &&
            caret < text.Length && text[caret] == ch)
        {
            e.Handled = true;
            EditorBox.CaretIndex = caret + 1;
            TriggerTypingPulse();
            UpdateCaretTarget();
            return;
        }

        if (closing is not null)
        {
            e.Handled = true;
            int selStart = EditorBox.SelectionStart;
            int selLen = EditorBox.SelectionLength;
            string selected = selLen > 0 ? text.Substring(selStart, selLen) : string.Empty;
            string replacement = ch + selected + closing;

            EditorBox.Text = text.Remove(selStart, selLen).Insert(selStart, replacement);
            EditorBox.CaretIndex = selStart + 1 + selLen;
            TriggerTypingPulse();
            UpdateCaretTarget();
        }
    }

    private void EditorBox_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Tab)
        {
            e.Handled = true;
            int selStart = EditorBox.SelectionStart;
            int selLen = EditorBox.SelectionLength;
            EditorBox.Text = EditorBox.Text.Remove(selStart, selLen).Insert(selStart, "    ");
            EditorBox.CaretIndex = selStart + 4;
            TriggerTypingPulse();
            UpdateCaretTarget();
            return;
        }

        if (e.Key == Key.Return)
        {
            int caret = EditorBox.CaretIndex;
            string text = EditorBox.Text;
            int lineStart = text.LastIndexOf('\n', Math.Max(0, caret - 1)) + 1;
            int indentLen = 0;
            while (lineStart + indentLen < caret && (text[lineStart + indentLen] == ' ' || text[lineStart + indentLen] == '\t'))
                indentLen++;
            if (indentLen > 0)
            {
                e.Handled = true;
                string indent = text.Substring(lineStart, indentLen);
                int selStart = EditorBox.SelectionStart;
                int selLen = EditorBox.SelectionLength;
                EditorBox.Text = text.Remove(selStart, selLen).Insert(selStart, "\n" + indent);
                EditorBox.CaretIndex = selStart + 1 + indent.Length;
                TriggerTypingPulse();
                UpdateCaretTarget();
            }
            return;
        }

        if (e.Key == Key.Back && EditorBox.SelectionLength == 0)
        {
            int caret = EditorBox.CaretIndex;
            string text = EditorBox.Text;
            if (caret > 0 && caret < text.Length)
            {
                char prev = text[caret - 1];
                char next = text[caret];
                bool isPair = (prev == '(' && next == ')') ||
                              (prev == '[' && next == ']') ||
                              (prev == '{' && next == '}') ||
                              (prev == '"' && next == '"') ||
                              (prev == '\'' && next == '\'');
                if (isPair)
                {
                    e.Handled = true;
                    EditorBox.Text = text.Remove(caret - 1, 2);
                    EditorBox.CaretIndex = caret - 1;
                    TriggerTypingPulse();
                    UpdateCaretTarget();
                }
            }
        }
    }

    private void NewTab_Click(object sender, RoutedEventArgs e)
    {
        _tabs.Add(new EditorTab { Title = $"Script {_tabs.Count + 1}", Content = "" });
        RefreshTabs(_tabs.Count - 1);
    }

    private void CloseTab_Click(object sender, RoutedEventArgs e)
    {
        if (_tabs.Count <= 1 || TabsList.SelectedIndex < 0)
            return;

        int idx = TabsList.SelectedIndex;
        _tabs.RemoveAt(idx);
        RefreshTabs(Math.Max(0, idx - 1));
    }

    private void Execute_Click(object sender, RoutedEventArgs e)
    {
        string code = EditorBox.Text;
        if (string.IsNullOrWhiteSpace(code))
            return;

        if (!IpcClient.SendPayload(code, out string err))
        {
            AppendConsole("Error", $"Execute failed: {err}");
        }
    }

    private void ClearEditor_Click(object sender, RoutedEventArgs e)
    {
        EditorBox.Clear();
    }

    private void OpenFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Luau / Lua Scripts (*.lua;*.luau;*.txt)|*.lua;*.luau;*.txt|All Files (*.*)|*.*",
            InitialDirectory = SettingsService.ScriptsDir
        };

        if (dlg.ShowDialog() != true)
            return;

        _tabs.Add(new EditorTab
        {
            Title = Path.GetFileName(dlg.FileName),
            Content = File.ReadAllText(dlg.FileName),
            FilePath = dlg.FileName
        });
        RefreshTabs(_tabs.Count - 1);
    }

    private void SaveFile_Click(object sender, RoutedEventArgs e)
    {
        if (TabsList.SelectedIndex < 0 || TabsList.SelectedIndex >= _tabs.Count)
            return;

        var tab = _tabs[TabsList.SelectedIndex];
        var dlg = new SaveFileDialog
        {
            Filter = "Luau Script (*.luau)|*.luau|Lua Script (*.lua)|*.lua|All Files (*.*)|*.*",
            FileName = tab.Title,
            InitialDirectory = SettingsService.ScriptsDir
        };

        if (dlg.ShowDialog() != true)
            return;

        File.WriteAllText(dlg.FileName, EditorBox.Text);
        tab.FilePath = dlg.FileName;
        tab.Title = Path.GetFileName(dlg.FileName);
        RefreshTabs(TabsList.SelectedIndex);
    }

    private void ClearConsole_Click(object sender, RoutedEventArgs e)
    {
        ConsoleBox.Document.Blocks.Clear();
    }

    private void CopyConsole_Click(object sender, RoutedEventArgs e)
    {
        var range = new TextRange(ConsoleBox.Document.ContentStart, ConsoleBox.Document.ContentEnd);
        Clipboard.SetText(range.Text);
    }
}
