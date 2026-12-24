# netwatch-cpp

A lightweight, cross-platform **C++17** HTTP access-log analyzer CLI for Nginx and Apache logs. Summarizes traffic per IP, highlights `4xx`/`5xx` error bursts, flags suspicious request spikes, and lists top requested endpoints.

## Features
- **Zero External Dependencies:** Pure C++17 standard library (`<regex>`, `<unordered_map>`, `<fstream>`).
- **Anomaly Flagging:** Automatically flags IPs exceeding configurable request or `4xx` error thresholds.
- **Cross-Platform CMake Build:** Builds cleanly on Linux, macOS, and Windows.

## Build & Run
```bash
cmake -B build
cmake --build build
./build/netwatch sample_access.log 10
```

## License
MIT
