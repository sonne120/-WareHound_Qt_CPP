#ifndef PIPE_SNIFFER_INTEGRATED_H
#define PIPE_SNIFFER_INTEGRATED_H

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QStringList>
#include <QVector>
#include <memory>
#include <atomic>
#include <cstdint>

#include "packetdata.h"

namespace sniff { class Pipeline; }

class PipeSnifferIntegrated : public QObject {
    Q_OBJECT

public:
    explicit PipeSnifferIntegrated(QObject* parent = nullptr);
    ~PipeSnifferIntegrated() override;

    bool startCapture(int deviceNumber);
    void stopCapture();

    bool isCapturing() const;
    quint64 getPacketCount() const;

    QStringList getDeviceList() const;

    void setUpdateInterval(int ms);
    int updateInterval() const;

signals:
    void packetCaptured(PacketDataPtr packet);
    void packetsBatchReady(QVector<PacketDataPtr> packets);
    void captureStarted();
    void captureStopped();
    void errorOccurred(const QString& error);
    void logMessage(const QString& message);

private slots:
    void onFlushTimer();

private:
    void onRawPacket(const uint8_t* data, uint32_t len);

    static PacketDataPtr parseFrame(const uint8_t* data, uint32_t len,
                                    quint64 packetNumber);

    std::unique_ptr<sniff::Pipeline> m_pipeline;
    std::atomic<bool>     m_running{false};
    std::atomic<quint64>  m_packetCount{0};

    QTimer*               m_flushTimer{nullptr};
    QMutex                m_pendingMutex;
    QVector<PacketDataPtr> m_pendingPackets;
    int                   m_updateIntervalMs{100};
};

#endif
