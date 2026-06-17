#include "pipe_sniffer_integrated.h"

#include "sniff/sniff.hpp"
#include "sniff/capture/device_scanner.hpp"

#include <QDateTime>
#include <QByteArray>
#include <cstring>
#include <cstdio>

PipeSnifferIntegrated::PipeSnifferIntegrated(QObject* parent)
    : QObject(parent)
{
    m_flushTimer = new QTimer(this);
    connect(m_flushTimer, &QTimer::timeout, this, &PipeSnifferIntegrated::onFlushTimer);
}

PipeSnifferIntegrated::~PipeSnifferIntegrated()
{
    stopCapture();
}

QStringList PipeSnifferIntegrated::getDeviceList() const
{
    QStringList out;
    try {
        for (const std::string& dev : sniff::capture::DeviceScanner::ListDevices())
            out << QString::fromStdString(dev);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[Sniffer] device list error: %s\n", e.what());
    }
    return out;
}


bool PipeSnifferIntegrated::startCapture(int deviceNumber)
{
    if (m_running.load()) {
        emit errorOccurred(QStringLiteral("Capture already running"));
        return false;
    }

    std::string iface;
    try {
        // combo index is 1-based here; DeviceScanner is 0-based.
        iface = sniff::capture::DeviceScanner::GetDeviceNameAt(deviceNumber - 1);
    } catch (const std::exception& e) {
        emit errorOccurred(QStringLiteral("Cannot resolve device: ") + e.what());
        return false;
    }
    if (iface.empty()) {
        emit errorOccurred(QStringLiteral("Empty interface name for device %1").arg(deviceNumber));
        return false;
    }

    sniff::PipelineConfig cfg;
    cfg.interface_name = iface;
    cfg.num_mappers    = 2;
    cfg.num_reducers   = 2;

    cfg.raw_packet_callback = [this](const uint8_t* data, uint32_t len) {
        onRawPacket(data, len);
    };

    m_packetCount.store(0);
    {
        QMutexLocker lock(&m_pendingMutex);
        m_pendingPackets.clear();
    }

    try {
        m_pipeline = std::make_unique<sniff::Pipeline>(std::move(cfg));
        m_pipeline->start();          // opens pcap + spins capture/mapper/reducer threads
    } catch (const std::exception& e) {
        m_pipeline.reset();
        emit errorOccurred(QStringLiteral("Failed to start capture: ") + e.what());
        return false;
    }

    m_running.store(true);
    m_flushTimer->start(m_updateIntervalMs);
    emit logMessage(QStringLiteral("Capturing on %1").arg(QString::fromStdString(iface)));
    emit captureStarted();
    return true;
}

void PipeSnifferIntegrated::stopCapture()
{
    if (!m_running.exchange(false))
        return;

    m_flushTimer->stop();

    if (m_pipeline) {
        m_pipeline->stop();           // joins all libsniffer threads (no more callbacks after this)
        m_pipeline.reset();
    }

    onFlushTimer();                   // drain whatever is still pending
    emit captureStopped();
}

bool PipeSnifferIntegrated::isCapturing() const { return m_running.load(); }
quint64 PipeSnifferIntegrated::getPacketCount() const { return m_packetCount.load(); }

void PipeSnifferIntegrated::setUpdateInterval(int ms)
{
    m_updateIntervalMs = ms;
    if (m_flushTimer->isActive())
        m_flushTimer->start(m_updateIntervalMs);
}
int PipeSnifferIntegrated::updateInterval() const { return m_updateIntervalMs; }


void PipeSnifferIntegrated::onRawPacket(const uint8_t* data, uint32_t len)
{
    const quint64 n = m_packetCount.fetch_add(1) + 1;
    PacketDataPtr pkt = parseFrame(data, len, n);
    if (!pkt)
        return;

    QMutexLocker lock(&m_pendingMutex);
    m_pendingPackets.push_back(std::move(pkt));
}

void PipeSnifferIntegrated::onFlushTimer()
{
    QVector<PacketDataPtr> batch;
    {
        QMutexLocker lock(&m_pendingMutex);
        if (m_pendingPackets.isEmpty())
            return;
        batch.swap(m_pendingPackets);
    }

    for (const PacketDataPtr& p : batch)
        emit packetCaptured(p);
    emit packetsBatchReady(batch);
}


namespace {

inline quint16 rd16(const uint8_t* p) { return quint16((p[0] << 8) | p[1]); }

QString macStr(const uint8_t* m)
{
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  m[0], m[1], m[2], m[3], m[4], m[5]);
    return QString::fromLatin1(buf);
}

QString ipv4Str(const uint8_t* p)
{
    return QStringLiteral("%1.%2.%3.%4").arg(p[0]).arg(p[1]).arg(p[2]).arg(p[3]);
}

QString ipv6Str(const uint8_t* p)
{
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%x:%x:%x:%x:%x:%x:%x:%x",
                  rd16(p),     rd16(p + 2),  rd16(p + 4),  rd16(p + 6),
                  rd16(p + 8), rd16(p + 10), rd16(p + 12), rd16(p + 14));
    return QString::fromLatin1(buf);
}

}

PacketDataPtr PipeSnifferIntegrated::parseFrame(const uint8_t* data, uint32_t len,
                                                quint64 packetNumber)
{
    if (!data || len < 14)            // need at least an Ethernet header
        return nullptr;

    auto pkt = std::make_shared<PacketData>();
    pkt->packetNumber = packetNumber;
    pkt->timestamp    = QDateTime::currentDateTime();
    pkt->length       = len;
    pkt->rawData      = QByteArray(reinterpret_cast<const char*>(data),
                              static_cast<int>(len));

    // --- Ethernet II ---
    pkt->destMac   = macStr(data);
    pkt->sourceMac = macStr(data + 6);
    pkt->dstMac    = pkt->destMac;
    pkt->srcMac    = pkt->sourceMac;

    quint16 ethType = rd16(data + 12);
    uint32_t off    = 14;

    // Skip 802.1Q VLAN tag(s) if present.
    while ((ethType == 0x8100 || ethType == 0x88A8) && off + 4 <= len) {
        ethType = rd16(data + off + 2);
        off += 4;
    }

    const uint8_t* l3 = data + off;
    uint32_t       l3len = len - off;
    uint8_t        proto = 0;
    const uint8_t* l4 = nullptr;
    uint32_t       l4len = 0;

    if (ethType == 0x0800 && l3len >= 20) {            // IPv4
        const uint8_t ihl = (l3[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > l3len) { pkt->protocol = QStringLiteral("IPv4"); return pkt; }
        proto = l3[9];
        pkt->sourceIP = ipv4Str(l3 + 12);
        pkt->destIP   = ipv4Str(l3 + 16);
        l4    = l3 + ihl;
        l4len = l3len - ihl;
    } else if (ethType == 0x86DD && l3len >= 40) {     // IPv6 (no ext-header walk)
        proto = l3[6];
        pkt->sourceIP = ipv6Str(l3 + 8);
        pkt->destIP   = ipv6Str(l3 + 24);
        l4    = l3 + 40;
        l4len = l3len - 40;
    } else if (ethType == 0x0806) {                    // ARP
        pkt->protocol = QStringLiteral("ARP");
        pkt->srcIp = pkt->sourceIP; pkt->dstIp = pkt->destIP;
        return pkt;
    } else {
        pkt->protocol = QStringLiteral("0x%1").arg(ethType, 4, 16, QChar('0'));
        return pkt;
    }

    pkt->srcIp = pkt->sourceIP;
    pkt->dstIp = pkt->destIP;

    switch (proto) {
    case 6:  // TCP
        pkt->protocol = QStringLiteral("TCP");
        if (l4 && l4len >= 14) {
            pkt->sourcePort = rd16(l4);
            pkt->destPort   = rd16(l4 + 2);
            const uint8_t flags = l4[13];
            pkt->flagFIN = flags & 0x01;
            pkt->flagSYN = flags & 0x02;
            pkt->flagRST = flags & 0x04;
            pkt->flagPSH = flags & 0x08;
            pkt->flagACK = flags & 0x10;
            pkt->flagURG = flags & 0x20;
        }
        break;
    case 17: // UDP
        pkt->protocol = QStringLiteral("UDP");
        if (l4 && l4len >= 4) {
            pkt->sourcePort = rd16(l4);
            pkt->destPort   = rd16(l4 + 2);
        }
        break;
    case 1:  pkt->protocol = QStringLiteral("ICMP");   break;
    case 58: pkt->protocol = QStringLiteral("ICMPv6"); break;
    case 2:  pkt->protocol = QStringLiteral("IGMP");   break;
    default: pkt->protocol = QStringLiteral("IP/%1").arg(proto); break;
    }

    pkt->srcPort = pkt->sourcePort;
    pkt->dstPort = pkt->destPort;
    pkt->info    = QStringLiteral("%1 %2:%3 -> %4:%5")
                    .arg(pkt->protocol)
                    .arg(pkt->sourceIP).arg(pkt->sourcePort)
                    .arg(pkt->destIP).arg(pkt->destPort);
    return pkt;
}
