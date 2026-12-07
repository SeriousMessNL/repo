#include <RBX/environment/libs/raknet/raknet.hpp>
#include <RBX/task_scheduler/task_scheduler.hpp>
#include <Utilitys/Communication/Communication.hpp>
#include <Utilitys/Globals.hpp>
#include <Utilitys/Log.hpp>
#include <atomic>
#include <mutex>
#include <random>
#include <thread>

namespace
{
// 32 hex characters, written next to the crash logs so only this user's tools
// can find it. The console/libcurl path is deliberately not used.
constexpr size_t kTokenBytes = 32;

std::string g_token;
std::atomic<bool> g_redirectOutput{true};
std::mutex g_outputClientsMutex;
std::vector<SOCKET> g_outputClients;

void LoadInitialSettings()
{
    char appdata[MAX_PATH]{};
    if (!GetEnvironmentVariableA("LOCALAPPDATA", appdata, MAX_PATH) || appdata[0] == '\0')
        return;

    const std::string path = std::string(appdata) + "\\Katalyst\\settings.json";
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return;

    char buf[4096]{};
    DWORD readBytes = 0;
    if (ReadFile(file, buf, sizeof(buf) - 1, &readBytes, nullptr) && readBytes > 0)
    {
        std::string json(buf, readBytes);
        if (json.find("\"RakNetEnabled\":true") != std::string::npos ||
            json.find("\"RakNetEnabled\": true") != std::string::npos)
            Raknet::SetEnabled(true);
        else if (json.find("\"RakNetEnabled\":false") != std::string::npos ||
                 json.find("\"RakNetEnabled\": false") != std::string::npos)
            Raknet::SetEnabled(false);

        if (json.find("\"RedirectOutput\":false") != std::string::npos ||
            json.find("\"RedirectOutput\": false") != std::string::npos)
            g_redirectOutput.store(false, std::memory_order_release);
        else if (json.find("\"RedirectOutput\":true") != std::string::npos ||
                 json.find("\"RedirectOutput\": true") != std::string::npos)
            g_redirectOutput.store(true, std::memory_order_release);
    }
    CloseHandle(file);
}

std::string GenerateToken()
{
    static const char *const hex = "0123456789abcdef";
    std::random_device device;
    std::string token;
    token.reserve(kTokenBytes);
    for (size_t index = 0; index < kTokenBytes; ++index)
        token += hex[device() & 0xF];
    return token;
}

void WriteTokenFile(const std::string &token)
{
    char appdata[MAX_PATH]{};
    if (!GetEnvironmentVariableA("LOCALAPPDATA", appdata, MAX_PATH) || appdata[0] == '\0')
        return;

    const std::string folder = std::string(appdata) + "\\Katalyst";
    CreateDirectoryA(folder.c_str(), nullptr);

    const std::string path = folder + "\\port.token";
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        LOGF("Communication", "Could not write token file: %d", GetLastError());
        return;
    }

    DWORD written = 0;
    WriteFile(file, token.data(), static_cast<DWORD>(token.size()), &written, nullptr);
    CloseHandle(file);
}

bool TokenMatches(const char *received)
{
    if (g_token.size() != kTokenBytes)
        return false;

    unsigned char difference = 0;
    for (size_t index = 0; index < kTokenBytes; ++index)
        difference |= static_cast<unsigned char>(received[index]) ^ static_cast<unsigned char>(g_token[index]);
    return difference == 0;
}
} // namespace

bool ReadExactSocket(SOCKET Socket, void *Buffer, size_t Size)
{
    size_t Total = 0;
    char *Out = static_cast<char *>(Buffer);
    while (Total < Size)
    {
        int Received = recv(Socket, Out + Total, static_cast<int>(Size - Total), 0);
        if (Received <= 0)
            return false;

        Total += static_cast<size_t>(Received);
    }

    return true;
}

void TcpServer()
{
    WSADATA Wsa;
    if (WSAStartup(MAKEWORD(2, 2), &Wsa) != 0)
        return;

    SOCKET ListenSocket = INVALID_SOCKET;
    SOCKET ClientSocket = INVALID_SOCKET;

    g_token = GenerateToken();
    WriteTokenFile(g_token);

    addrinfo Hints{};
    addrinfo *Result = nullptr;

    Hints.ai_family = AF_INET;
    Hints.ai_socktype = SOCK_STREAM;
    Hints.ai_protocol = IPPROTO_TCP;
    Hints.ai_flags = AI_PASSIVE;

    if (getaddrinfo((("127.0.0.1")), (("6969")), &Hints, &Result) != 0)
    {
        WSACleanup();
        return;
    }

    ListenSocket = socket(Result->ai_family, Result->ai_socktype, Result->ai_protocol);
    if (ListenSocket == INVALID_SOCKET)
    {
        freeaddrinfo(Result);
        WSACleanup();
        return;
    }

    // No SO_REUSEADDR: it would let another local process take the port first
    // and speak for the module.
    if (bind(ListenSocket, Result->ai_addr, static_cast<int>(Result->ai_addrlen)) == SOCKET_ERROR)
    {
        LOGF("Communication", "TCP bind failed: %d", WSAGetLastError());
        closesocket(ListenSocket);
        freeaddrinfo(Result);
        WSACleanup();
        return;
    }

    freeaddrinfo(Result);
    if (listen(ListenSocket, SOMAXCONN) == SOCKET_ERROR)
    {
        closesocket(ListenSocket);
        WSACleanup();
        return;
    }

    LOGF("Communication", "Listening on 127.0.0.1:6969");

    while (true)
    {
        ClientSocket = accept(ListenSocket, nullptr, nullptr);
        if (ClientSocket == INVALID_SOCKET)
        {
            Sleep(100);
            continue;
        }

        char ReceivedToken[kTokenBytes]{};
        if (!ReadExactSocket(ClientSocket, ReceivedToken, sizeof(ReceivedToken)) || !TokenMatches(ReceivedToken))
        {
            LOGF("Communication", "Rejected connection with a bad token");
            closesocket(ClientSocket);
            continue;
        }

        uint32_t NetLen = 0;
        if (!ReadExactSocket(ClientSocket, &NetLen, sizeof(NetLen)))
        {
            closesocket(ClientSocket);
            continue;
        }

        uint32_t ScriptLen = ntohl(NetLen);
        if (ScriptLen == 0 || ScriptLen > (8 * 1024 * 1024))
        {
            closesocket(ClientSocket);
            continue;
        }

        std::vector<char> Buffer(ScriptLen);
        if (!ReadExactSocket(ClientSocket, Buffer.data(), ScriptLen))
        {
            closesocket(ClientSocket);
            continue;
        }

        std::string Script(Buffer.data(), Buffer.size());
        if (Script.rfind("__KATALYST_CFG__:", 0) == 0)
        {
            const std::string cmd = Script.substr(17);
            if (cmd == "raknet=1")
                Raknet::SetEnabled(true);
            else if (cmd == "raknet=0")
                Raknet::SetEnabled(false);
            else if (cmd == "redirect_output=1")
                g_redirectOutput.store(true, std::memory_order_release);
            else if (cmd == "redirect_output=0")
                g_redirectOutput.store(false, std::memory_order_release);
        }
        else
        {
            task_scheduler::RequestExecution(Script);
        }

        closesocket(ClientSocket);
    }

    closesocket(ListenSocket);
    WSACleanup();
}

void OutputServer()
{
    WSADATA Wsa;
    if (WSAStartup(MAKEWORD(2, 2), &Wsa) != 0)
        return;

    addrinfo Hints{};
    addrinfo *Result = nullptr;
    Hints.ai_family = AF_INET;
    Hints.ai_socktype = SOCK_STREAM;
    Hints.ai_protocol = IPPROTO_TCP;
    Hints.ai_flags = AI_PASSIVE;

    if (getaddrinfo("127.0.0.1", "6970", &Hints, &Result) != 0)
    {
        WSACleanup();
        return;
    }

    SOCKET ListenSocket = socket(Result->ai_family, Result->ai_socktype, Result->ai_protocol);
    if (ListenSocket == INVALID_SOCKET)
    {
        freeaddrinfo(Result);
        WSACleanup();
        return;
    }

    if (bind(ListenSocket, Result->ai_addr, static_cast<int>(Result->ai_addrlen)) == SOCKET_ERROR)
    {
        closesocket(ListenSocket);
        freeaddrinfo(Result);
        WSACleanup();
        return;
    }

    freeaddrinfo(Result);
    if (listen(ListenSocket, SOMAXCONN) == SOCKET_ERROR)
    {
        closesocket(ListenSocket);
        WSACleanup();
        return;
    }

    while (true)
    {
        SOCKET Client = accept(ListenSocket, nullptr, nullptr);
        if (Client == INVALID_SOCKET)
        {
            Sleep(100);
            continue;
        }

        char ReceivedToken[kTokenBytes]{};
        if (!ReadExactSocket(Client, ReceivedToken, sizeof(ReceivedToken)) || !TokenMatches(ReceivedToken))
        {
            closesocket(Client);
            continue;
        }

        std::lock_guard<std::mutex> lk(g_outputClientsMutex);
        g_outputClients.push_back(Client);
    }
}

void Communication::SetRedirectOutput(bool enabled)
{
    g_redirectOutput.store(enabled, std::memory_order_release);
}

bool Communication::IsRedirectOutputEnabled()
{
    return g_redirectOutput.load(std::memory_order_acquire);
}

void Communication::BroadcastOutput(const std::string &level, const std::string &message)
{
    if (!IsRedirectOutputEnabled())
        return;

    std::string escaped;
    escaped.reserve(level.size() + message.size() + 8);
    escaped.append(level);
    escaped.push_back('|');
    for (char c : message)
    {
        if (c == '\n')
            escaped.append("\\n");
        else if (c == '\r')
            escaped.append("\\r");
        else if (c == '\\')
            escaped.append("\\\\");
        else
            escaped.push_back(c);
    }
    escaped.push_back('\n');

    std::lock_guard<std::mutex> lk(g_outputClientsMutex);
    for (auto it = g_outputClients.begin(); it != g_outputClients.end();)
    {
        int sent = send(*it, escaped.data(), static_cast<int>(escaped.size()), 0);
        if (sent == SOCKET_ERROR)
        {
            closesocket(*it);
            it = g_outputClients.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void Communication::Initialize()
{
    LoadInitialSettings();
    std::thread(TcpServer).detach();
    std::thread(OutputServer).detach();
}
