#pragma once

#include <imgui/imgui.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct LogEntry
{
    std::string content;
    ImU32 color;
    bool visible;
};

class LogManager
{
  public:
    void add_log(const std::string &msg, ImU32 color = IM_COL32(255, 255, 255, 255))
    {
        std::lock_guard<std::mutex> lk(mtx);
        entries.push_back({msg, color, true});
        version.fetch_add(1, std::memory_order_relaxed);
        if (entries.size() > 5000)
            entries.erase(entries.begin(), entries.begin() + 1000);
    }

    void clear_log_info()
    {
        std::lock_guard<std::mutex> lk(mtx);
        entries.clear();
        version.fetch_add(1, std::memory_order_relaxed);
    }

    // The copy is rebuilt only when a line was added, so the render thread no
    // longer copies the whole buffer on every frame. Call from one thread.
    const std::vector<LogEntry> &snapshot()
    {
        const uint64_t current = version.load(std::memory_order_relaxed);
        if (current != cached_version)
        {
            std::lock_guard<std::mutex> lk(mtx);
            cached = entries;
            cached_version = current;
        }
        return cached;
    }

  private:
    std::vector<LogEntry> entries;
    std::vector<LogEntry> cached;
    std::mutex mtx;
    std::atomic<uint64_t> version{0};
    uint64_t cached_version = 0;
};

inline LogManager log_mgr;
