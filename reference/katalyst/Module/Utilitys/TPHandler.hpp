#pragma once
#include <RBX/task_scheduler/task_scheduler.hpp>
#include <Renderer/Renderer.hpp>
#include <Utilitys/Globals.hpp>
#include <Utilitys/Utils.hpp>
#include <Windows.h>
#include <atomic>
#include <thread>

namespace TpHandler
{
inline void Initialize()
{
    static std::atomic<bool> running{false};
    if (running.exchange(true))
        return;

    std::thread([]() {
#ifdef _DEBUG
        OutputDebugStringA("[Isaeva] TpHandler: starting\n");
#endif
        Renderer::AddConsoleLog(("INFO"), ("TpHandler"), ("Starting TeleportHandler..."));

        task_scheduler::TeleportHandler();
    }).detach();
}
} // namespace TpHandler
