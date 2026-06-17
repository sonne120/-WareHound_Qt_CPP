#include "mainwindow.h"
#include "filter_delegate.h"
#include <QMenuBar>
#include <QToolBar>
#include <QStatusBar>
#include <QFileDialog>
#include <QMessageBox>
#include <QHeaderView>
#include <QFile>
#include <QTextStream>
#include <QDateTime>
#include <QScrollBar>
#include <QDockWidget>
#include <QMouseEvent>
#include <QDialog>
#include <QtCharts/QChart>
#include <QtCharts/QBarSet>
#include <QtCharts/QPieSlice>
#include <QScrollArea>
#include <QPainter>
#include <algorithm>

MainWindow::MainWindow(
    std::shared_ptr<EventBus> eventBus,
    std::shared_ptr<IPacketRepository> repository,
    QWidget *parent)
    : QMainWindow(parent)
    , m_eventBus(eventBus)
    , m_repository(repository)
    , m_sniffer(new PipeSnifferIntegrated(this))
    , m_model(new PacketModel(this))
    , m_statsTimer(new QTimer(this))
    , m_filterDelegate(new FilterDelegate(this)) {
    
    setupUI();
    
    connect(m_filterDelegate, &FilterDelegate::filterChanged,
            this, [this](const QString& filterText) {
                m_model->setFilter(filterText);
                applyCurrentFilter();
            });

    connect(m_sniffer, &PipeSnifferIntegrated::packetCaptured,
            this, &MainWindow::onPacketCaptured);
    connect(m_sniffer, &PipeSnifferIntegrated::captureStarted,
            this, &MainWindow::onCaptureStarted);
    connect(m_sniffer, &PipeSnifferIntegrated::captureStopped,
            this, &MainWindow::onCaptureStopped);
    connect(m_sniffer, &PipeSnifferIntegrated::errorOccurred,
            this, &MainWindow::onErrorOccurred);
    
    connect(m_statsTimer, &QTimer::timeout, this, &MainWindow::updateStatisticsTimer);
    m_statsTimer->setInterval(1000);
    
    loadDevices();
}

MainWindow::~MainWindow() {
    m_sniffer->stopCapture();
    }

void MainWindow::setupUI() {
    setWindowTitle("WireHound");
    resize(1200, 800);
    
    createSideMenu();
    createToolBar();
    createCentralWidget();
    createStatisticsPanel();

    // Status bar
    statusBar()->showMessage("Ready");
}

void MainWindow::createSideMenu() {
    m_sideMenu = new QDockWidget("Menu", this);
    m_sideMenu->setAllowedAreas(Qt::LeftDockWidgetArea);
    m_sideMenu->setFeatures(QDockWidget::NoDockWidgetFeatures);
    

    QWidget* emptyTitle = new QWidget();
    m_sideMenu->setTitleBarWidget(emptyTitle);

    QWidget* menuWidget = new QWidget();

    menuWidget->setStyleSheet("background-color: #f5f5f5;"); 
    
    QVBoxLayout* layout = new QVBoxLayout(menuWidget);
    layout->setContentsMargins(0, 20, 0, 0);
    layout->setSpacing(5);
    layout->setAlignment(Qt::AlignTop);

    auto createMenuBtn = [this, layout](const QString& text, std::function<void()> slot) {
        QPushButton* btn = new QPushButton(text);
        btn->setStyleSheet(
            "QPushButton { "
            "  text-align: left; "
            "  padding: 15px 20px; "
            "  border: none; "
            "  background: transparent; "
            "  font-size: 14px; "
            "  color: #333; "
            "}"
            "QPushButton:hover { "
            "  background-color: #e0e0e0; "
            "}"
        );
        btn->setCursor(Qt::PointingHandCursor);
        connect(btn, &QPushButton::clicked, this, [this, slot]() {
            slot();
            // m_sideMenu->hide()
        });
        layout->addWidget(btn);
    };

    // Header label
    QLabel* title = new QLabel("   WireHound Menu");
    title->setStyleSheet("font-weight: bold; font-size: 16px; color: #555; margin-bottom: 20px;");
    layout->addWidget(title);

    createMenuBtn("  Start Capture", [this](){ onStartCaptureClicked(); });
    createMenuBtn("  Stop Capture", [this](){ onStopCaptureClicked(); });
    createMenuBtn("  Clear Packets", [this](){ onClearPacketsClicked(); });
    
    QFrame* line1 = new QFrame();
    line1->setFrameShape(QFrame::HLine);
    line1->setStyleSheet("color: #ccc; background-color: #ccc; margin: 10px 0;");
    line1->setFixedHeight(1);
    layout->addWidget(line1);

    createMenuBtn("  Export CSV...", [this](){ onExportCSVClicked(); });
    createMenuBtn("  Export Text...", [this](){ onExportTextClicked(); });

    QFrame* line2 = new QFrame();
    line2->setFrameShape(QFrame::HLine);
    line2->setStyleSheet("color: #ccc; background-color: #ccc; margin: 10px 0;");
    line2->setFixedHeight(1);
    layout->addWidget(line2);
    createMenuBtn("  About", [this]() {
      QMessageBox::about(this, "About WireHound",
                          "<h3>WireHound v1.0</h3>"
                          "<p>High-performance network packet analyzer.</p>"
                          "<p>Built with <b>Qt 6</b> and <b>libpcap</b>.</p>"
                          "<p>Architecture: Producer-Consumer via Pipes.</p>");
    });

    // Spacer
    layout->addStretch();
    
    createMenuBtn("  Exit", [this](){ close(); });

    m_sideMenu->setWidget(menuWidget);
    addDockWidget(Qt::LeftDockWidgetArea, m_sideMenu);
    m_sideMenu->hide(); 
}

void MainWindow::createMenuBar() {
    QMenuBar* menuBar = new QMenuBar(this);

    menuBar->setNativeMenuBar(false); 

    setMenuBar(menuBar);
    
    // File menu
    QMenu* fileMenu = menuBar->addMenu("&File");
    
    QIcon csvIcon = QIcon::fromTheme("text-csv"); 
    QAction* exportCSVAction = fileMenu->addAction(csvIcon, "Export to &CSV...");
    exportCSVAction->setShortcut(QKeySequence("Ctrl+E"));
    exportCSVAction->setStatusTip("Export captured packets to a CSV file");
    connect(exportCSVAction, &QAction::triggered, this, &MainWindow::onExportCSVClicked);
    
    QIcon txtIcon = QIcon::fromTheme("text-plain");
    QAction* exportTextAction = fileMenu->addAction(txtIcon, "Export to &Text...");
    exportTextAction->setShortcut(QKeySequence("Ctrl+Shift+E"));
    exportTextAction->setStatusTip("Export captured packets to a text report");
    connect(exportTextAction, &QAction::triggered, this, &MainWindow::onExportTextClicked);
    
    fileMenu->addSeparator();
    
    QAction* exitAction = fileMenu->addAction("E&xit");
    exitAction->setShortcut(QKeySequence::Quit);
    connect(exitAction, &QAction::triggered, this, &QWidget::close);
    
    // View Menu
    QMenu* viewMenu = menuBar->addMenu("&View");
    
    // Help menu
    QMenu* helpMenu = menuBar->addMenu("&Help");
    
    QAction* aboutAction = helpMenu->addAction("&About WireHound");
    connect(aboutAction, &QAction::triggered, [this]() {
        QMessageBox::about(this, "About WireHound",
                          "<h3>WireHound v1.0</h3>"
                          "<p>High-performance network packet analyzer.</p>"
                          "<p>Built with <b>Qt 6</b> and <b>libpcap</b>.</p>"
                          "<p>Architecture: Producer-Consumer via Pipes.</p>");
    });
}

void MainWindow::createToolBar() {
    QToolBar* toolBar = addToolBar("Main Toolbar");
    toolBar->setMovable(false);
    

    // Hamburger Menu Button
    QPushButton* menuBtn = new QPushButton("☰");
    menuBtn->setToolTip("Toggle Menu");
    menuBtn->setFlat(true);

    menuBtn->setStyleSheet("font-size: 24px; font-weight: bold; border: none; padding: 5px;");
    menuBtn->setCursor(Qt::PointingHandCursor);
    toolBar->addWidget(menuBtn);

    QWidget* emptySpacer = new QWidget();
    emptySpacer->setFixedWidth(10);
    toolBar->addWidget(emptySpacer);
    
    // Toggle side menu visibility
    connect(menuBtn, &QPushButton::clicked, this, [this]() {
        if (m_sideMenu->isHidden()) {
            m_sideMenu->show();
        } else {
            m_sideMenu->hide();
        }
    });

    toolBar->addSeparator();

    toolBar->addWidget(new QLabel("Device: "));
    m_deviceCombo = new QComboBox();
    m_deviceCombo->setMinimumWidth(250);
    toolBar->addWidget(m_deviceCombo);
    toolBar->addSeparator();

    m_startButton = new QPushButton("Start Capture");
    m_stopButton = new QPushButton("Stop Capture");
    m_clearButton = new QPushButton("Clear");
    
    toolBar->addWidget(m_startButton);
    toolBar->addWidget(m_stopButton);
    toolBar->addSeparator();
    toolBar->addWidget(m_clearButton);
    
    connect(m_startButton, &QPushButton::clicked, this, &MainWindow::onStartCaptureClicked);
    connect(m_stopButton, &QPushButton::clicked, this, &MainWindow::onStopCaptureClicked);
    connect(m_clearButton, &QPushButton::clicked, this, &MainWindow::onClearPacketsClicked);
    
    m_stopButton->setEnabled(false);
}

void MainWindow::createCentralWidget() {
    m_centralWidget = new QWidget(this);
    setCentralWidget(m_centralWidget);
    
    m_mainLayout = new QVBoxLayout(m_centralWidget);
    
    QHBoxLayout* filterLayout = new QHBoxLayout();
    
    QLabel* filterLabel = new QLabel("Filter:");
    m_filterEdit = new QLineEdit();
    m_filterEdit->setPlaceholderText("Enter filter (e.g., tcp, 192.168, port 80, ip.src == 10.0.0.1)");
    m_filterEdit->setClearButtonEnabled(true);
    
    m_filterTypeCombo = new QComboBox();
    m_filterTypeCombo->addItem("Simple", static_cast<int>(FilterDelegate::FilterType::Simple));
    m_filterTypeCombo->addItem("Protocol", static_cast<int>(FilterDelegate::FilterType::Protocol));
    m_filterTypeCombo->addItem("IP Address", static_cast<int>(FilterDelegate::FilterType::IP));
    m_filterTypeCombo->addItem("Port", static_cast<int>(FilterDelegate::FilterType::Port));
    m_filterTypeCombo->addItem("Host Name", static_cast<int>(FilterDelegate::FilterType::HostName));
    m_filterTypeCombo->addItem("Advanced", static_cast<int>(FilterDelegate::FilterType::Advanced));
    m_filterTypeCombo->setToolTip("Select filter type");
    
    m_clearFilterButton = new QPushButton("Clear");
    m_clearFilterButton->setToolTip("Clear filter");
    
    filterLayout->addWidget(filterLabel);
    filterLayout->addWidget(m_filterEdit, 1);  // Stretch
    filterLayout->addWidget(m_filterTypeCombo);
    filterLayout->addWidget(m_clearFilterButton);
    
    m_mainLayout->addLayout(filterLayout);
    
    connect(m_filterEdit, &QLineEdit::textChanged,
            this, &MainWindow::onFilterChangedUI);
    connect(m_filterTypeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int index) {
                auto type = static_cast<FilterDelegate::FilterType>(m_filterTypeCombo->itemData(index).toInt());
                m_filterDelegate->setFilterType(type);
                m_filterDelegate->setFilterText(m_filterEdit->text());
            });
    connect(m_clearFilterButton, &QPushButton::clicked,
            this, [this]() {
                m_filterEdit->clear();
                m_filterDelegate->clear();
            });
    
    QSplitter* splitter = new QSplitter(Qt::Vertical);
    
    // Packet Table
    m_packetTable = new QTableView();
    m_packetTable->setModel(m_model);
    m_packetTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_packetTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_packetTable->setAlternatingRowColors(true);
    m_packetTable->horizontalHeader()->setStretchLastSection(true);
    m_packetTable->verticalHeader()->setVisible(false);
    
    // Set column widths
    m_packetTable->setColumnWidth(PacketModel::Number, 80);
    m_packetTable->setColumnWidth(PacketModel::Time, 120);
    m_packetTable->setColumnWidth(PacketModel::SourceIP, 150);
    m_packetTable->setColumnWidth(PacketModel::DestIP, 150);
    m_packetTable->setColumnWidth(PacketModel::Protocol, 100);
    m_packetTable->setColumnWidth(PacketModel::Length, 80);

    

    m_packetTable->setMinimumHeight(200);
    m_packetTable->horizontalHeader()->setVisible(true);
    m_packetTable->setSortingEnabled(false);
    m_packetTable->setShowGrid(true);
    
    connect(m_packetTable->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, &MainWindow::onPacketSelectedUI);
            
    connect(m_packetTable, &QTableView::doubleClicked,
            this, &MainWindow::onPacketDoubleClicked);
    
    splitter->addWidget(m_packetTable);
    

    m_detailsTabs = new QTabWidget();
    
    m_detailsText = new QTextEdit();
    m_detailsText->setReadOnly(true);
    m_detailsText->setFont(QFont("Courier", 12));
    
    m_hexDumpText = new QTextEdit();
    m_hexDumpText->setReadOnly(true);
    m_hexDumpText->setFont(QFont("Courier", 12));
    
    m_detailsTabs->addTab(m_detailsText, "Packet Details");
    m_detailsTabs->addTab(m_hexDumpText, "Hex Dump");
    
    splitter->addWidget(m_detailsTabs);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 1);
    
    m_mainLayout->addWidget(splitter);
    
    
    // Statistics Bar
    QHBoxLayout* statsLayout = new QHBoxLayout();
    
    m_packetsLabel = new QLabel("Packets: 0");
    m_displayedLabel = new QLabel("Displayed: 0");
    m_statusLabel = new QLabel("Status: Ready");
    
    statsLayout->addWidget(m_packetsLabel);
    statsLayout->addWidget(m_displayedLabel);
    statsLayout->addStretch();
    statsLayout->addWidget(m_statusLabel);
    
    m_mainLayout->addLayout(statsLayout);
}

void MainWindow::loadDevices() {
    m_deviceCombo->clear();
    QStringList devices = m_sniffer->getDeviceList();
    
    if (devices.isEmpty()) {
        m_deviceCombo->addItem("No devices found");
        m_deviceCombo->setEnabled(false);
        m_startButton->setEnabled(false);
    } else {
        m_deviceCombo->addItems(devices);
        m_deviceCombo->setEnabled(true);
        m_startButton->setEnabled(true);

        if (m_deviceCombo->count() > 0)
             m_deviceCombo->setCurrentIndex(0);
    }
    
    m_statusLabel->setText("Status: Ready");
}


void MainWindow::enableCaptureControls(bool capturing) {
    m_startButton->setEnabled(!capturing);
    m_stopButton->setEnabled(capturing);
}

void MainWindow::applyCurrentFilter() {
    std::vector<PacketDataPtr> filtered;
    
    auto allPackets = m_repository->getAll();
    
    for (const auto& packet : allPackets) {
        if (m_filterDelegate->matches(packet)) {
            filtered.push_back(packet);
        }
    }
    
    m_displayedPackets = filtered;
    m_model->setPackets(filtered);
    
    m_packetsLabel->setText(QString("Packets: %1").arg(allPackets.size()));
    m_displayedLabel->setText(QString("Displayed: %1").arg(filtered.size()));
}

QString MainWindow::formatBytes(quint64 bytes) {
    const quint64 KB = 1024;
    const quint64 MB = KB * 1024;
    const quint64 GB = MB * 1024;
    
    if (bytes >= GB) {
        return QString("%1 GB").arg(bytes / (double)GB, 0, 'f', 2);
    } else if (bytes >= MB) {
        return QString("%1 MB").arg(bytes / (double)MB, 0, 'f', 2);
    } else if (bytes >= KB) {
        return QString("%1 KB").arg(bytes / (double)KB, 0, 'f', 2);
    } else {
        return QString("%1 B").arg(bytes);
    }
}

QString MainWindow::formatHexDump(const QByteArray& data) {
    QString result;
    const int bytesPerLine = 16;

    for (int i = 0; i < data.size(); i += bytesPerLine) {
        result += QString("%1  ").arg(i, 8, 16, QChar('0')).toUpper();

        // Hex values
        for (int j = 0; j < bytesPerLine; ++j) {
            if (i + j < data.size()) {
                result += QString("%1 ").arg((unsigned char)data[i + j], 2, 16, QChar('0')).toUpper();
            } else {
                result += "   ";
            }
            if (j == 7) result += " ";
        }

        result += " ";

        // ASCII representation
        for (int j = 0; j < bytesPerLine && (i + j) < data.size(); ++j) {
            unsigned char c = data[i + j];
            result += (c >= 32 && c <= 126) ? QChar(c) : QChar('.');
        }

        result += "\n";
    }

    return result;
}

void MainWindow::displayPackets(const std::vector<PacketDataPtr>& packets) {

    size_t currentSize = m_displayedPackets.size();
    size_t newSize = packets.size();
    
    if (newSize > currentSize && newSize < currentSize + 10) {
        for (size_t i = currentSize; i < newSize; ++i) {
            m_model->addPacket(packets[i]);
        }
        m_displayedPackets = packets;
        m_packetTable->scrollToBottom();
        return;
    }
    
    m_displayedPackets = packets;
    m_model->setPackets(packets);
    
    if (!packets.empty()) {
        m_packetTable->scrollToBottom();
    }
}

void MainWindow::displayPacketDetails(const PacketDataPtr& packet) {
    updatePacketDetailsUI(packet);
}

void MainWindow::setDeviceList(const std::vector<std::string>& devices) {
    Q_UNUSED(devices)
}

void MainWindow::updateStatistics(int totalPackets, int displayedPackets, uint64_t totalBytes) {
    m_packetsLabel->setText(QString("Total: %1").arg(totalPackets));
    m_displayedLabel->setText(QString("Displayed: %1 (%2)")
                              .arg(displayedPackets)
                              .arg(formatBytes(totalBytes)));
}

void MainWindow::setCaptureState(bool capturing) {
    enableCaptureControls(capturing);
    if (capturing) {
        m_statsTimer->start();
    } else {
        m_statsTimer->stop();
    }
}

void MainWindow::showMessage(const std::string& message) {
    QString qmsg = QString::fromStdString(message);
    m_statusLabel->setText("Status: " + qmsg);
    statusBar()->showMessage(qmsg);
}

void MainWindow::showError(const std::string& error) {
    QMessageBox::warning(this, "Error", QString::fromStdString(error));
}

void MainWindow::onStartCaptureClicked() {

    int deviceNumber = m_deviceCombo->currentIndex() + 1;
    
    if (deviceNumber <= 0) deviceNumber = 1;
    
    m_sniffer->startCapture(deviceNumber);
}

void MainWindow::onStopCaptureClicked() {
    m_sniffer->stopCapture();
}

void MainWindow::onClearPacketsClicked() {
    m_model->clear();
    m_displayedPackets.clear();
    m_repository->clear();
    resetStatistics();
    updateStatisticsPanel();
    statusBar()->showMessage("Packets cleared");
}

void MainWindow::onDeviceChangedUI(int index) {
    Q_UNUSED(index)
}

void MainWindow::onFilterChangedUI(const QString& text) {
    m_filterDelegate->setFilterText(text);
}

void MainWindow::onPacketSelectedUI(const QModelIndex& index) {
    if (!index.isValid()) {
        return;
    }
    
    int row = index.row();
    PacketDataPtr packet = m_model->getPacket(row);
    if (packet) {
        updatePacketDetailsUI(packet);
        updatePacketDetailsUI(packet);
    }
}

void MainWindow::onExportCSVClicked() {
    QString filename = QFileDialog::getSaveFileName(this, "Export to CSV",
                                                    QDir::homePath() + "/packets.csv", 
                                                    "CSV Files (*.csv)");
    if (filename.isEmpty()) {
        return;
    }

    QFile file(filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::critical(this, "Export Error", "Could not open file for writing: " + file.errorString());
        return;
    }

    QTextStream out(&file);

    out << "No.,Time,Source,Destination,Protocol,Length,Info\n";

    int rows = m_model->rowCount();
    for (int i = 0; i < rows; ++i) {
        auto packet = m_model->getPacket(i);
        if (!packet) continue;

        out << packet->packetNumber << ","
            << packet->timestamp.toString("yyyy-MM-dd hh:mm:ss.zzz") << ","
            << packet->sourceIP << ","
            << packet->destIP << ","
            << packet->protocol << ","
            << packet->length << ","
            << "\"" << packet->info.replace("\"", "\"\"") << "\"\n";
    }

    file.close();
    statusBar()->showMessage(QString("Exported %1 packets to CSV").arg(rows), 3000);
}

void MainWindow::onExportTextClicked() {
    QString filename = QFileDialog::getSaveFileName(this, "Export to Text",
                                                    QDir::homePath() + "/packets.txt", 
                                                    "Text Files (*.txt)");
    if (filename.isEmpty()) {
        return;
    }

    QFile file(filename);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::critical(this, "Export Error", "Could not open file for writing: " + file.errorString());
        return;
    }

    QTextStream out(&file);
    out << "Packet Capture Report\n";
    out << "Generated: " << QDateTime::currentDateTime().toString() << "\n";
    out << "Total Packets: " << m_model->rowCount() << "\n";
    out << "================================================================================\n\n";

    int rows = m_model->rowCount();
    for (int i = 0; i < rows; ++i) {
        auto packet = m_model->getPacket(i);
        if (!packet) continue;

        out << QString("Packet #%1\n").arg(packet->packetNumber);
        out << QString("Time:      %1\n").arg(packet->timestamp.toString("hh:mm:ss.zzz"));
        out << QString("Protocol:  %1\n").arg(packet->protocol);
        out << QString("Source:    %1:%2 (%3)\n").arg(packet->sourceIP).arg(packet->sourcePort).arg(packet->sourceMac);
        out << QString("Dest:      %1:%2 (%3)\n").arg(packet->destIP).arg(packet->destPort).arg(packet->destMac);
        out << QString("Length:    %1 bytes\n").arg(packet->length);
        out << QString("Info:      %1\n").arg(packet->info);
        out << "--------------------------------------------------------------------------------\n";
    }

    file.close();
    statusBar()->showMessage(QString("Exported %1 packets to Text").arg(rows), 3000);
}
void MainWindow::onPacketCaptured(PacketDataPtr packet) {
    m_model->addPacket(packet);

    m_displayedPackets.push_back(packet);

    m_repository->add(packet);

    accumulateStatistics(packet);

    m_eventBus->publish(Event(EventType::PacketCaptured, packet));
}

void MainWindow::onCaptureStarted() {
    enableCaptureControls(true);
    resetStatistics();
    m_captureStartTime = QDateTime::currentDateTime();
    m_statsTimer->start();
    statusBar()->showMessage("Capturing packets...");
    m_eventBus->publish(Event(EventType::CaptureStarted));
}

void MainWindow::onCaptureStopped() {
    enableCaptureControls(false);
    m_statsTimer->stop();
    statusBar()->showMessage("Capture stopped");
    m_eventBus->publish(Event(EventType::CaptureStopped));
}

void MainWindow::onErrorOccurred(const QString& error) {
    m_eventBus->publish(Event(EventType::CaptureError, error.toStdString()));
    showMessage(error.toStdString());
    showError(error.toStdString());
}

void MainWindow::updateStatisticsTimer() {

    int totalPackets = static_cast<int>(m_sniffer->getPacketCount());
    int displayedPackets = m_model->rowCount();
    
    m_packetsLabel->setText(QString("Total: %1").arg(totalPackets));
    m_displayedLabel->setText(QString("Displayed: %1").arg(displayedPackets));

    // Sample packets-this-second for the live line chart (timer fires every 1s)
    double delta = static_cast<double>(m_statTotalPackets - m_lastSampleTotal);
    m_lastSampleTotal = m_statTotalPackets;
    m_ppsHistory.append(delta);
    while (m_ppsHistory.size() > kPpsWindow)
        m_ppsHistory.removeFirst();

    updateStatisticsPanel();
}


void MainWindow::createStatisticsPanel() {
    m_statsDock = new QDockWidget("Statistics", this);
    m_statsDock->setAllowedAreas(Qt::RightDockWidgetArea | Qt::LeftDockWidgetArea);

    QWidget* panel = new QWidget();
    QVBoxLayout* layout = new QVBoxLayout(panel);

    // Capture summary
    QGroupBox* summaryBox = new QGroupBox("Capture Summary");
    QVBoxLayout* summaryLayout = new QVBoxLayout(summaryBox);
    m_summaryLabel = new QLabel("No capture running.");
    m_summaryLabel->setTextFormat(Qt::RichText);
    m_summaryLabel->setWordWrap(true);
    summaryLayout->addWidget(m_summaryLabel);
    layout->addWidget(summaryBox);

    // ---- Packets/sec ----
    QChart* ppsChart = new QChart();
    ppsChart->legend()->hide();
    ppsChart->setMargins(QMargins(2, 2, 2, 2));
    m_ppsSeries = new QLineSeries();
    m_ppsSeries->setColor(QColor("#007AFF"));
    ppsChart->addSeries(m_ppsSeries);
    m_ppsAxisX = new QValueAxis();
    m_ppsAxisX->setRange(-kPpsWindow, 0);
    m_ppsAxisX->setLabelFormat("%d");
    m_ppsAxisX->setTitleText("seconds");
    m_ppsAxisY = new QValueAxis();
    m_ppsAxisY->setRange(0, 10);
    m_ppsAxisY->setLabelFormat("%d");
    ppsChart->addAxis(m_ppsAxisX, Qt::AlignBottom);
    ppsChart->addAxis(m_ppsAxisY, Qt::AlignLeft);
    m_ppsSeries->attachAxis(m_ppsAxisX);
    m_ppsSeries->attachAxis(m_ppsAxisY);
    QChartView* ppsView = new QChartView(ppsChart);
    ppsView->setRenderHint(QPainter::Antialiasing);
    ppsView->setMinimumHeight(160);
    QGroupBox* ppsBox = new QGroupBox("Packets / sec (last 60s)");
    QVBoxLayout* ppsLayout = new QVBoxLayout(ppsBox);
    ppsLayout->addWidget(ppsView);
    layout->addWidget(ppsBox);

    // ---- Protocol donut ----
    QChart* protoChart = new QChart();
    protoChart->setMargins(QMargins(2, 2, 2, 2));
    protoChart->legend()->setAlignment(Qt::AlignRight);
    m_protoPie = new QPieSeries();
    m_protoPie->setHoleSize(0.40);   // donut
    protoChart->addSeries(m_protoPie);
    QChartView* protoView = new QChartView(protoChart);
    protoView->setRenderHint(QPainter::Antialiasing);
    protoView->setMinimumHeight(180);
    QGroupBox* protoBox = new QGroupBox("Protocols");
    QVBoxLayout* protoLayout = new QVBoxLayout(protoBox);
    protoLayout->addWidget(protoView);
    layout->addWidget(protoBox);

    // ---- Top talkers (source IPs) horizontal bar chart ----
    QChart* talkerChart = new QChart();
    talkerChart->legend()->hide();
    talkerChart->setMargins(QMargins(2, 2, 2, 2));
    m_talkerBars = new QHorizontalBarSeries();
    talkerChart->addSeries(m_talkerBars);
    m_talkerAxisY = new QBarCategoryAxis();
    m_talkerAxisX = new QValueAxis();
    m_talkerAxisX->setLabelFormat("%d");
    talkerChart->addAxis(m_talkerAxisX, Qt::AlignBottom);
    talkerChart->addAxis(m_talkerAxisY, Qt::AlignLeft);
    m_talkerBars->attachAxis(m_talkerAxisX);
    m_talkerBars->attachAxis(m_talkerAxisY);
    QChartView* talkerView = new QChartView(talkerChart);
    talkerView->setRenderHint(QPainter::Antialiasing);
    talkerView->setMinimumHeight(180);
    QGroupBox* talkerBox = new QGroupBox("Top Talkers (Source IP, packets)");
    QVBoxLayout* talkerLayout = new QVBoxLayout(talkerBox);
    talkerLayout->addWidget(talkerView);
    layout->addWidget(talkerBox);

    // ---- Top ports (kept as a compact table for detail) ----
    QGroupBox* portBox = new QGroupBox("Top Ports");
    QVBoxLayout* portLayout = new QVBoxLayout(portBox);
    m_portTable = new QTableWidget(0, 3);
    m_portTable->setHorizontalHeaderLabels({"Port", "Packets", "Bytes"});
    m_portTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_portTable->setSelectionMode(QAbstractItemView::NoSelection);
    m_portTable->verticalHeader()->setVisible(false);
    m_portTable->horizontalHeader()->setStretchLastSection(true);
    m_portTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_portTable->setMaximumHeight(180);
    portLayout->addWidget(m_portTable);
    layout->addWidget(portBox);

    layout->addStretch();

    QScrollArea* scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setWidget(panel);

    m_statsDock->setWidget(scroll);
    addDockWidget(Qt::RightDockWidgetArea, m_statsDock);

    updateStatisticsPanel();
}

void MainWindow::accumulateStatistics(const PacketDataPtr& packet) {
    if (!packet) return;

    ++m_statTotalPackets;
    m_statTotalBytes += packet->length;

    QString proto = packet->protocol.isEmpty() ? QStringLiteral("Other")
                                                : packet->protocol;
    auto& ps = m_protoStats[proto];
    ps.first  += 1;
    ps.second += packet->length;

    if (!packet->sourceIP.isEmpty()) {
        auto& ts = m_talkerStats[packet->sourceIP];
        ts.first  += 1;
        ts.second += packet->length;
    }

    // Count both endpoints' ports when present (TCP/UDP)
    for (quint16 port : {packet->sourcePort, packet->destPort}) {
        if (port != 0) {
            auto& pp = m_portStats[port];
            pp.first  += 1;
            pp.second += packet->length;
        }
    }
}

void MainWindow::resetStatistics() {
    m_statTotalPackets = 0;
    m_statTotalBytes = 0;
    m_captureStartTime = QDateTime();
    m_protoStats.clear();
    m_talkerStats.clear();
    m_portStats.clear();
    m_ppsHistory.clear();
    m_lastSampleTotal = 0;
}

void MainWindow::updateStatisticsPanel() {
    if (!m_summaryLabel) return;

    //Capture summary
    double seconds = 0.0;
    if (m_captureStartTime.isValid()) {
        seconds = m_captureStartTime.msecsTo(QDateTime::currentDateTime()) / 1000.0;
    }
    double pps  = seconds > 0.0 ? m_statTotalPackets / seconds : 0.0;
    double mbps = seconds > 0.0 ? (m_statTotalBytes * 8.0) / (seconds * 1e6) : 0.0;

    m_summaryLabel->setText(
        QString("<b>Total packets:</b> %1<br>"
                "<b>Total data:</b> %2<br>"
                "<b>Duration:</b> %3 s<br>"
                "<b>Throughput:</b> %4 pkt/s &nbsp; %5 Mbps<br>"
                "<b>Unique talkers:</b> %6 &nbsp; <b>Protocols:</b> %7")
            .arg(m_statTotalPackets)
            .arg(formatBytes(m_statTotalBytes))
            .arg(seconds, 0, 'f', 1)
            .arg(pps, 0, 'f', 1)
            .arg(mbps, 0, 'f', 3)
            .arg(m_talkerStats.size())
            .arg(m_protoStats.size()));

    struct Row { QString key; quint64 packets; quint64 bytes; };
    auto byPackets = [](const Row& a, const Row& b) { return a.packets > b.packets; };

    //Packets/sec line chart
    if (m_ppsSeries) {
        QList<QPointF> pts;
        const int n = m_ppsHistory.size();
        double maxY = 1.0;
        for (int i = 0; i < n; ++i) {
            double x = i - (n - 1);   // newest sample at x = 0
            pts.append(QPointF(x, m_ppsHistory[i]));
            maxY = std::max(maxY, m_ppsHistory[i]);
        }
        m_ppsSeries->replace(pts);
        m_ppsAxisY->setRange(0, maxY * 1.2);
    }

    //Protocol
    if (m_protoPie) {
        m_protoPie->clear();
        QList<Row> protoRows;
        for (auto it = m_protoStats.constBegin(); it != m_protoStats.constEnd(); ++it)
            protoRows.append({it.key(), it.value().first, it.value().second});
        std::sort(protoRows.begin(), protoRows.end(), byPackets);
        for (const Row& r : protoRows) {
            double pct = m_statTotalPackets > 0
                             ? (r.packets * 100.0) / m_statTotalPackets : 0.0;
            QPieSlice* slice = m_protoPie->append(
                QString("%1 %2%").arg(r.key).arg(pct, 0, 'f', 1), r.packets);
            slice->setLabelVisible(false);
        }
    }

    //Top talkers horizontal bar
    if (m_talkerBars) {
        QList<Row> talkerRows;
        for (auto it = m_talkerStats.constBegin(); it != m_talkerStats.constEnd(); ++it)
            talkerRows.append({it.key(), it.value().first, it.value().second});
        std::sort(talkerRows.begin(), talkerRows.end(), byPackets);
        if (talkerRows.size() > 8) talkerRows = talkerRows.mid(0, 8);

        m_talkerBars->clear();
        QBarSet* set = new QBarSet("packets");
        set->setColor(QColor("#007AFF"));
        QStringList categories;
        double maxX = 1.0;
        // QBarCategoryAxis lists bottom-to-top, so reverse for descending top-down.
        for (auto it = talkerRows.rbegin(); it != talkerRows.rend(); ++it) {
            *set << static_cast<double>(it->packets);
            categories << it->key;
            maxX = std::max(maxX, static_cast<double>(it->packets));
        }
        m_talkerBars->append(set);
        m_talkerAxisY->clear();
        m_talkerAxisY->append(categories);
        m_talkerAxisX->setRange(0, maxX * 1.1);
    }

    //Top ports table
    if (m_portTable) {
        QList<Row> portRows;
        for (auto it = m_portStats.constBegin(); it != m_portStats.constEnd(); ++it)
            portRows.append({QString::number(it.key()), it.value().first, it.value().second});
        std::sort(portRows.begin(), portRows.end(), byPackets);
        if (portRows.size() > 10) portRows = portRows.mid(0, 10);

        m_portTable->setRowCount(portRows.size());
        for (int i = 0; i < portRows.size(); ++i) {
            const Row& r = portRows[i];
            m_portTable->setItem(i, 0, new QTableWidgetItem(r.key));
            QTableWidgetItem* pktItem = new QTableWidgetItem(QString::number(r.packets));
            pktItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            m_portTable->setItem(i, 1, pktItem);
            QTableWidgetItem* byteItem = new QTableWidgetItem(formatBytes(r.bytes));
            byteItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            m_portTable->setItem(i, 2, byteItem);
        }
    }
}

void MainWindow::updatePacketDetailsUI(PacketDataPtr packet) {

    QString details;
    details += QString("Packet #%1\n").arg(packet->packetNumber);
    details += QString("Time: %1\n").arg(packet->timestamp.toString());
    details += QString("Length: %1 bytes\n\n").arg(packet->length);
    
    details += "Source:\n";
    details += QString("  IP: %1\n").arg(packet->srcIp);
    details += QString("  Port: %1\n").arg(packet->srcPort);
    details += QString("  MAC: %1\n\n").arg(packet->srcMac);
    
    details += "Destination:\n";
    details += QString("  IP: %1\n").arg(packet->dstIp);
    details += QString("  Port: %1\n").arg(packet->dstPort);
    details += QString("  MAC: %1\n\n").arg(packet->dstMac);
    
    details += QString("Protocol: %1\n").arg(packet->protocol);
    details += QString("Host Name: %1\n").arg(packet->hostName);
    details += QString("Info: %1\n").arg(packet->info);
    
    m_detailsText->setText(details);
    
    // Hex dump
    m_hexDumpText->setText(formatHexDump(packet->rawData));
}

void MainWindow::onPacketDoubleClicked(const QModelIndex& index) {
    if (!index.isValid()) return;
    
    int row = index.row();
    PacketDataPtr packet = m_model->getPacket(row);
    if (!packet) return;
    
    QDialog* dialog = new QDialog(this);
    dialog->setWindowTitle(QString("Packet #%1 Details").arg(packet->packetNumber));
    dialog->resize(700, 600);
    
    QVBoxLayout* layout = new QVBoxLayout(dialog);
    
    QTextEdit* textEdit = new QTextEdit(dialog);
    textEdit->setReadOnly(true);
    QFont font("Courier");
    font.setStyleHint(QFont::Monospace);
    font.setPointSize(10);
    textEdit->setFont(font);
    
    QString details;
    details += QString("Packet #%1\n").arg(packet->packetNumber);
    details += QString("Time:   %1\n").arg(packet->timestamp.toString("yyyy-MM-dd hh:mm:ss.zzz"));
    details += QString("Length: %1 bytes\n").arg(packet->length);
    details += "--------------------------------------------------\n";
    
    details += "Source:\n";
    details += QString("  IP:   %1\n").arg(packet->srcIp);
    details += QString("  Port: %1\n").arg(packet->srcPort);
    details += QString("  MAC:  %1\n\n").arg(packet->srcMac);
    
    details += "Destination:\n";
    details += QString("  IP:   %1\n").arg(packet->dstIp);
    details += QString("  Port: %1\n").arg(packet->dstPort);
    details += QString("  MAC:  %1\n").arg(packet->dstMac);
    
    details += "--------------------------------------------------\n";
    details += QString("Protocol: %1\n").arg(packet->protocol);
    details += QString("Host Name: %1\n").arg(packet->hostName);
    details += QString("Info:     %1\n").arg(packet->info);
    details += "--------------------------------------------------\n";
    details += "Hex Dump:\n\n";
    details += formatHexDump(packet->rawData);
    
    textEdit->setPlainText(details);
    
    layout->addWidget(textEdit);
    
    QPushButton* closeBtn = new QPushButton("Close", dialog);
    connect(closeBtn, &QPushButton::clicked, dialog, &QDialog::accept);
    layout->addWidget(closeBtn, 0, Qt::AlignCenter);
    
    dialog->exec();
}
