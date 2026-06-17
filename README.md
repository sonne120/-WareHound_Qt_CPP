# WireHound

## Overview
WireHound is a multi-platform network packet analyzer built with **Qt 6 Widgets** (C++) for the user interface and the **WareHound.Sniffer** capture engine (`libsniffer`) on top of **libpcap** (or WinPcap/Npcap on Windows).

The capture engine runs **in-process**: the UI hosts a lock-free Mapper/Shuffler/Reducer pipeline on background threads and receives parsed packets through a callback, which are then marshalled onto the Qt UI thread in batches. There is no separate process or named-pipe IPC in this build — the design keeps the high-speed capture loop off the UI thread so the interface stays responsive under load.

### Key Features
*   **Packet Capture**: Real-time capture from any selected network interface.
*   **Protocol Analysis**: Parsing of Ethernet, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6 and ARP headers.
*   **Live Visualization**: A responsive Qt table view of live traffic, with per-packet detail and a hex dump.
*   **Statistics Dashboard**: Live **Qt Charts** — packets/sec line graph, protocol donut, and a Top-Talkers bar chart, plus a capture summary and top-ports table.
*   **Search & Filtering**: Filter packets by IP, protocol, port, etc.
*   **Export**: Save captured packets to CSV or a text report.
*   **Cross-Platform**: macOS, Linux, and Windows.

## Architecture

The system follows a Producer-Consumer pattern. The `sniff::Pipeline` (producer) captures and parses on its own threads; the Qt UI (consumer) is decoupled from it by a thread-safe buffer that is flushed to the GUI thread on a timer.

### Component Diagram

```mermaid
flowchart LR
    subgraph UI [Qt 6 UI thread]
        MW[MainWindow]
        PM[PacketModel] --> TV[QTableView]
        DASH["Qt Charts"]
        MW --> PM
        MW --> DASH
    end
    subgraph CTRL [Controller]
        PSI[PipeSnifferIntegrated]
        BUF["buffer<br/>(QMutex)"]
        FT["flush QTimer<br/>~100ms"]
        PSI --> BUF
        FT --> BUF
    end
    subgraph LIB [WareHound.Sniffer]
        PIPE[sniff::Pipeline] --> CAP[PcapSource] --> MAP[Mapper] --> SHUF[Shuffler] --> RED[Reducers]
    end
    NIC([NIC])

    MW -->|start/stop| PSI
    PSI -->|build+start| PIPE
    CAP -->|libpcap| NIC
    RED -.->|callback| ORP["onRawPacket<br/>parseFrame"]
    ORP -.-> BUF
    FT ==>|packetCaptured queued| MW

    style UI fill:#e1f5fe,stroke:#01579b
    style CTRL fill:#fff3e0,stroke:#e65100
    style LIB fill:#e8f5e9,stroke:#1b5e20
    style NIC fill:#f3e5f5,stroke:#4a148c
```

### Flow Description

1.  **Start** — `MainWindow::onStartCaptureClicked()` resolves the chosen interface and calls `PipeSnifferIntegrated::startCapture()`.
2.  **Pipeline** — `PipeSnifferIntegrated` fills a `sniff::PipelineConfig` (interface name, mappers/reducers, and a `raw_packet_callback`) and constructs/starts a `sniff::Pipeline`. The pipeline opens pcap and spins up its capture + mapper + reducer threads.
3.  **Capture & parse** — for every captured frame the pipeline invokes `raw_packet_callback` → `onRawPacket()`, which parses the bytes into a `PacketData` (`parseFrame()`) and pushes it into a mutex-guarded pending buffer. *(runs on a pipeline thread)*
4.  **Hand-off to UI** — a `QTimer` (`onFlushTimer`, ~100 ms) swaps the buffer and emits `packetCaptured` / `packetsBatchReady` as **queued** Qt signals, crossing safely onto the UI thread.
5.  **Display** — `MainWindow::onPacketCaptured()` adds the packet to `PacketModel` (rendered by `QTableView`), stores it in the repository, publishes an EventBus event, and feeds `accumulateStatistics()`.
6.  **Statistics** — a 1-second timer (`updateStatisticsTimer`) samples packets/sec and calls `updateStatisticsPanel()`, refreshing the Qt Charts dashboard (packets/sec line, protocol donut, Top-Talkers bars) and the summary/ports table.

## Usage

### Prerequisites
*   CMake ≥ 3.16
*   **Qt 6** with the **Qt Charts** module (`Core`, `Widgets`, `Charts`)
*   libpcap (macOS/Linux) or the Npcap SDK (Windows)
*   Network access on first configure — the sniffer engine is pulled via CMake `FetchContent` from `github.com/sonne120/libsniffer`.

### Build
```bash
cmake -S . -B build            # add -DCMAKE_PREFIX_PATH=/path/to/qt if Qt isn't auto-found
cmake --build build -j
```
On macOS with Homebrew Qt, point CMake at it explicitly:
```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=/opt/homebrew/opt/qt
cmake --build build -j
```

### Run
```bash
./build/app/WireHound
```
> **Live capture requires elevated privileges.** On macOS/Linux, opening an interface needs root access to the BPF/packet devices:
> ```bash
> sudo ./build/app/WireHound
> ```
> Without it, starting a capture fails with a "permission denied" error. Then select your active interface (e.g. **en0** on macOS) and press **Start Capture**.
