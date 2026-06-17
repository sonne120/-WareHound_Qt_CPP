#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTableView>
#include <QTextEdit>
#include <QComboBox>
#include <QLineEdit>
#include <QPushButton>
#include <QLabel>
#include <QTimer>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QTabWidget>
#include <QSplitter>
#include <QDockWidget>
#include <QTableWidget>
#include <QHash>
#include <QPair>
#include <QDateTime>
#include <QVector>
#include <QtCharts/QChartView>
#include <QtCharts/QLineSeries>
#include <QtCharts/QValueAxis>
#include <QtCharts/QPieSeries>
#include <QtCharts/QHorizontalBarSeries>
#include <QtCharts/QBarCategoryAxis>
#include <memory>
#include "pipe_sniffer_integrated.h"
#include "packetmodel.h"
#include "packetdata.h"
#include "mvp_interfaces.h"
#include "eventbus.h"
#include "packet_repository.h"
#include "filter_delegate.h"

class MainWindow : public QMainWindow, public IPacketSnifferView {
    Q_OBJECT
    
public:
    explicit MainWindow(
        std::shared_ptr<EventBus> eventBus,
        std::shared_ptr<IPacketRepository> repository,
        QWidget *parent = nullptr);
    ~MainWindow();
    
    // IPacketSnifferView interface implementation
    void displayPackets(const std::vector<PacketDataPtr>& packets) override;
    void displayPacketDetails(const PacketDataPtr& packet) override;
    void setDeviceList(const std::vector<std::string>& devices) override;
    void updateStatistics(int totalPackets, int displayedPackets, uint64_t totalBytes) override;
    void setCaptureState(bool capturing) override;
    void showMessage(const std::string& message) override;
    void showError(const std::string& error) override;
    
    void onStartCaptureClicked();
    void onStopCaptureClicked();
    void onClearPacketsClicked();
    void onDeviceChangedUI(int index);
    void onFilterChangedUI(const QString& text);
    void onPacketSelectedUI(const QModelIndex& index);
    void onPacketDoubleClicked(const QModelIndex& index); // for double click
    void onExportCSVClicked();
    void onExportTextClicked();
    
    void onPacketCaptured(PacketDataPtr packet);
    void onCaptureStarted();
    void onCaptureStopped();
    void onErrorOccurred(const QString& error);
    
    void updateStatisticsTimer();
    
private:
    void setupUI();
    void createMenuBar();
    void createToolBar();
    void createSideMenu();
    void createCentralWidget();
    void createStatisticsPanel();
    void loadDevices();

    void accumulateStatistics(const PacketDataPtr& packet);
    void resetStatistics();
    void updateStatisticsPanel();
    
    void updatePacketDetailsUI(PacketDataPtr packet);
    void enableCaptureControls(bool capturing);
    void applyCurrentFilter();
    QString formatBytes(quint64 bytes);
    QString formatHexDump(const QByteArray& data);
    
    std::shared_ptr<EventBus> m_eventBus;
    std::shared_ptr<IPacketRepository> m_repository;
    
    QWidget* m_centralWidget;
    QVBoxLayout* m_mainLayout;
    
    QPushButton* m_startButton;
    QComboBox* m_deviceCombo;
    QPushButton* m_stopButton;
    QPushButton* m_clearButton;
    
    QTableView* m_packetTable;
    QTabWidget* m_detailsTabs;
    QTextEdit* m_detailsText;
    QTextEdit* m_hexDumpText;
    
    QLineEdit* m_filterEdit;
    QComboBox* m_filterTypeCombo;
    QPushButton* m_clearFilterButton;
    
    QLabel* m_packetsLabel;
    QLabel* m_displayedLabel;
    QLabel* m_statusLabel;


    QDockWidget* m_statsDock;
    QLabel* m_summaryLabel;
    QTableWidget* m_portTable;

    QLineSeries*        m_ppsSeries = nullptr;   // packets/sec line
    QValueAxis*         m_ppsAxisX = nullptr;
    QValueAxis*         m_ppsAxisY = nullptr;
    QPieSeries*         m_protoPie = nullptr;     // protocol
    QHorizontalBarSeries* m_talkerBars = nullptr; // top source IPs
    QBarCategoryAxis*   m_talkerAxisY = nullptr;
    QValueAxis*         m_talkerAxisX = nullptr;
    QVector<double>     m_ppsHistory;             // last N per-second packet
    quint64             m_lastSampleTotal = 0;
    static constexpr int kPpsWindow = 60;


    quint64 m_statTotalPackets = 0;
    quint64 m_statTotalBytes = 0;
    QDateTime m_captureStartTime;
    QHash<QString, QPair<quint64, quint64>> m_protoStats;
    QHash<QString, QPair<quint64, quint64>> m_talkerStats;
    QHash<quint16, QPair<quint64, quint64>> m_portStats;
    
    PipeSnifferIntegrated* m_sniffer;
    PacketModel* m_model;
    QTimer* m_statsTimer;
    
    FilterDelegate* m_filterDelegate;
    

    QDockWidget* m_sideMenu;
    
    std::vector<PacketDataPtr> m_displayedPackets;
};

#endif
