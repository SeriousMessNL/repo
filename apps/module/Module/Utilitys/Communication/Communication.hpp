#pragma once

#include <WS2tcpip.h>
#include <WinSock2.h>
#include <string>
#include <thread>
#include <vector>

namespace Communication
{
void Initialize();
void BroadcastOutput(const std::string &level, const std::string &message);
void SetRedirectOutput(bool enabled);
bool IsRedirectOutputEnabled();
}
