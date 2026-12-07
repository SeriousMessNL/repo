using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace KatalystApp.Services;

public static class InjectorService
{
    private const uint PROCESS_CREATE_THREAD = 0x0002;
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_WRITE = 0x0020;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint MEM_COMMIT = 0x00001000;
    private const uint MEM_RESERVE = 0x00002000;
    private const uint MEM_RELEASE = 0x00008000;
    private const uint PAGE_READWRITE = 0x04;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string lpModuleName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out IntPtr lpThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

    public static string? FindModuleDll()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, "Module.dll"),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "katalyst", "Module", "x64", "Release", "Module.dll")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "katalyst", "dist", "4ea8", "Module.dll")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "katalyst", "dist", "a6be", "Module.dll")),
            Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, "Module.dll")),
            Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, "katalyst", "Module", "x64", "Release", "Module.dll")),
        };

        return candidates.FirstOrDefault(File.Exists);
    }

    public static Process? FindRobloxProcess()
    {
        return Process.GetProcessesByName("RobloxPlayerBeta").FirstOrDefault();
    }

    public static bool Inject(int pid, string dllPath, out string error)
    {
        error = string.Empty;
        if (!File.Exists(dllPath))
        {
            error = $"Module.dll not found at {dllPath}";
            return false;
        }

        IntPtr hProc = OpenProcess(
            PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
            false, pid);

        if (hProc == IntPtr.Zero)
        {
            error = $"OpenProcess failed (Win32 error {Marshal.GetLastWin32Error()})";
            return false;
        }

        IntPtr allocMem = IntPtr.Zero;
        try
        {
            byte[] dllBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
            allocMem = VirtualAllocEx(hProc, IntPtr.Zero, (UIntPtr)dllBytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (allocMem == IntPtr.Zero)
            {
                error = $"VirtualAllocEx failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            if (!WriteProcessMemory(hProc, allocMem, dllBytes, (UIntPtr)dllBytes.Length, out _))
            {
                error = $"WriteProcessMemory failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            IntPtr hKernel32 = GetModuleHandle("kernel32.dll");
            IntPtr loadLibraryAddr = GetProcAddress(hKernel32, "LoadLibraryW");
            if (loadLibraryAddr == IntPtr.Zero)
            {
                error = "Failed to resolve LoadLibraryW";
                return false;
            }

            IntPtr hThread = CreateRemoteThread(hProc, IntPtr.Zero, UIntPtr.Zero, loadLibraryAddr, allocMem, 0, out _);
            if (hThread == IntPtr.Zero)
            {
                error = $"CreateRemoteThread failed (Win32 error {Marshal.GetLastWin32Error()})";
                return false;
            }

            uint waitResult = WaitForSingleObject(hThread, 5000);
            uint exitCode = 0;
            bool gotExit = GetExitCodeThread(hThread, out exitCode);
            CloseHandle(hThread);

            bool isLoaded = false;
            try
            {
                string targetFileName = Path.GetFileName(dllPath);
                using var targetProc = Process.GetProcessById(pid);
                foreach (ProcessModule mod in targetProc.Modules)
                {
                    if (string.Equals(mod.ModuleName, targetFileName, StringComparison.OrdinalIgnoreCase))
                    {
                        isLoaded = true;
                        break;
                    }
                }
            }
            catch
            {
            }

            if (!isLoaded)
            {
                string codeStr = gotExit ? $"0x{exitCode:X}" : "unknown";
                error = $"Module.dll did not load into RobloxPlayerBeta.exe (wait={waitResult}, exit={codeStr}). Standard CreateRemoteThread(LoadLibraryW) is blocked by RobloxPlayerBeta.exe; load Module.dll using a compatible external loader and KatalystApp will attach automatically.";
                return false;
            }

            return true;
        }
        finally
        {
            if (allocMem != IntPtr.Zero)
                VirtualFreeEx(hProc, allocMem, UIntPtr.Zero, MEM_RELEASE);
            CloseHandle(hProc);
        }
    }
}
