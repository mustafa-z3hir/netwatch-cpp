#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <regex>
#include <string>
#include <unordered_map>
#include <vector>

struct IpStats {
    size_t total = 0;
    size_t err4xx = 0;
    size_t err5xx = 0;
};

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "netwatch-cpp — Lightweight HTTP Access Log Analyzer (C++17)\n"
                  << "Usage: netwatch <access.log> [alert_threshold]\n";
        return 0;
    }

    const std::string logPath = argv[1];
    const size_t threshold = (argc >= 3) ? static_cast<size_t>(std::stoul(argv[2])) : 20;

    std::ifstream file(logPath);
    if (!file.is_open()) {
        std::cerr << "Error: could not open log file: " << logPath << "\n";
        return 1;
    }

    // Matches common/combined Nginx & Apache log format: IP ... "METHOD PATH HTTP/x.x" STATUS
    const std::regex pattern(R"(^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+\"([A-Z]+)\s+(\S+)[^\"]*\"\s+(\d{3}))");
    std::smatch match;

    std::unordered_map<std::string, IpStats> byIp;
    std::unordered_map<std::string, size_t> byPath;
    size_t totalLines = 0;
    size_t parsedLines = 0;

    std::string line;
    while (std::getline(file, line)) {
        ++totalLines;
        if (std::regex_search(line, match, pattern)) {
            ++parsedLines;
            const std::string ip = match[1].str();
            const std::string path = match[3].str();
            const int status = std::stoi(match[4].str());

            auto& st = byIp[ip];
            st.total++;
            if (status >= 400 && status < 500) st.err4xx++;
            if (status >= 500) st.err5xx++;
            byPath[path]++;
        }
    }

    std::vector<std::pair<std::string, IpStats>> sortedIps(byIp.begin(), byIp.end());
    std::sort(sortedIps.begin(), sortedIps.end(),
              [](const auto& a, const auto& b) { return a.second.total > b.second.total; });

    std::cout << "=== NetWatch Log Summary ===\n";
    std::cout << "Lines read: " << totalLines << " | Parsed: " << parsedLines
              << " | Unique IPs: " << byIp.size() << "\n\n";

    std::cout << std::left << std::setw(18) << "IP Address"
              << std::setw(10) << "Requests"
              << std::setw(8) << "4xx"
              << std::setw(8) << "5xx"
              << "Status\n";
    std::cout << std::string(56, '-') << "\n";

    size_t shown = 0;
    for (const auto& [ip, st] : sortedIps) {
        if (shown++ >= 15) break;
        const bool flagged = (st.total >= threshold) || (st.err4xx >= 10);
        std::cout << std::left << std::setw(18) << ip
                  << std::setw(10) << st.total
                  << std::setw(8) << st.err4xx
                  << std::setw(8) << st.err5xx
                  << (flagged ? "[ALERT: HIGH RATE / ERRORS]" : "OK") << "\n";
    }

    std::vector<std::pair<std::string, size_t>> sortedPaths(byPath.begin(), byPath.end());
    std::sort(sortedPaths.begin(), sortedPaths.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });

    std::cout << "\nTop Requested Paths:\n";
    for (size_t i = 0; i < sortedPaths.size() && i < 8; ++i) {
        std::cout << "  " << std::setw(6) << sortedPaths[i].second << "  " << sortedPaths[i].first << "\n";
    }

    return 0;
}
