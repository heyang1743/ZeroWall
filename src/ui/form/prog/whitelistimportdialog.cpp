#include "whitelistimportdialog.h"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTabWidget>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <conf/confappmanager.h>
#include <form/controls/controlutil.h>
#include <fortglobal.h>
#include <manager/windowmanager.h>

using namespace Fort;

namespace {

inline constexpr int EntryIndexRole = Qt::UserRole + 1;

QString signatureDisplayText(const WhitelistEntry &e)
{
    if (e.isWildcard)
        return WhitelistImportDialog::tr("Wildcard");

    if (e.isSignatureValid) {
        return e.publisher.isEmpty() ? WhitelistImportDialog::tr("Signed")
                                     : WhitelistImportDialog::tr("Signed: %1").arg(e.publisher);
    }

    if (e.isSigned)
        return WhitelistImportDialog::tr("Invalid signature");

    return WhitelistImportDialog::tr("Unsigned");
}

} // namespace

WhitelistImportDialog::WhitelistImportDialog(QWidget *parent) : QDialog(parent)
{
    setupUi();
    populatePresetsTree();
    populateLocalScanTree();
    updateSelectionSummary();
}

void WhitelistImportDialog::setupUi()
{
    setWindowTitle(tr("Import Whitelist"));
    setFont(WindowManager::defaultFont());
    resize(780, 540);

    m_tabs = new QTabWidget(this);
    m_tabs->addTab(setupPresetsTab(), tr("Built-in Presets"));
    m_tabs->addTab(setupLocalScanTab(), tr("Local Machine Scan"));

    m_labelSummary = new QLabel(this);

    m_btImport = new QPushButton(tr("Import Selected"), this);
    m_btImport->setDefault(true);
    connect(m_btImport, &QPushButton::clicked, this, &WhitelistImportDialog::importSelected);

    m_btCancel = new QPushButton(tr("Cancel"), this);
    connect(m_btCancel, &QPushButton::clicked, this, &QDialog::reject);

    auto bottomLayout = new QHBoxLayout();
    bottomLayout->addWidget(m_labelSummary, 1);
    bottomLayout->addWidget(m_btImport);
    bottomLayout->addWidget(m_btCancel);

    auto mainLayout = ControlUtil::createVLayout(/*margin=*/8);
    mainLayout->addWidget(m_tabs, 1);
    mainLayout->addLayout(bottomLayout);
    setLayout(mainLayout);
}

QWidget *WhitelistImportDialog::setupPresetsTab()
{
    auto widget = new QWidget(this);

    auto hint = new QLabel(
            tr("Select preset categories or individual programs to allow. Existing program rules "
               "will not be overwritten."),
            widget);
    hint->setWordWrap(true);

    m_presetsTree = new QTreeWidget(widget);
    m_presetsTree->setColumnCount(3);
    m_presetsTree->setHeaderLabels({ tr("Program / Category"), tr("Path"), tr("Type") });
    m_presetsTree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_presetsTree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_presetsTree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    connect(m_presetsTree, &QTreeWidget::itemChanged, this,
            &WhitelistImportDialog::updateSelectionSummary);

    auto layout = ControlUtil::createVLayout(/*margin=*/6);
    layout->addWidget(hint);
    layout->addWidget(m_presetsTree, 1);
    widget->setLayout(layout);
    return widget;
}

QWidget *WhitelistImportDialog::setupLocalScanTab()
{
    auto widget = new QWidget(this);

    m_btRescan = new QPushButton(tr("Rescan Local Machine"), widget);
    connect(m_btRescan, &QPushButton::clicked, this, &WhitelistImportDialog::populateLocalScanTree);

    m_btSelectSigned = new QPushButton(tr("Select All Validly Signed"), widget);
    connect(m_btSelectSigned, &QPushButton::clicked, this,
            &WhitelistImportDialog::selectAllSignedLocal);

    auto topLayout = new QHBoxLayout();
    topLayout->addWidget(m_btRescan);
    topLayout->addWidget(m_btSelectSigned);
    topLayout->addStretch();

    m_localTree = new QTreeWidget(widget);
    m_localTree->setColumnCount(3);
    m_localTree->setHeaderLabels({ tr("Program"), tr("Path"), tr("Signature") });
    m_localTree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_localTree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_localTree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    connect(m_localTree, &QTreeWidget::itemChanged, this,
            &WhitelistImportDialog::updateSelectionSummary);

    auto layout = ControlUtil::createVLayout(/*margin=*/6);
    layout->addLayout(topLayout);
    layout->addWidget(m_localTree, 1);
    widget->setLayout(layout);
    return widget;
}

void WhitelistImportDialog::populatePresetsTree()
{
    QSignalBlocker blocker(m_presetsTree);
    m_presetsTree->clear();

    const auto categories = WhitelistManager::loadPresetCategories();
    for (const WhitelistCategory &cat : categories) {
        auto catItem = new QTreeWidgetItem(m_presetsTree);
        catItem->setFlags(catItem->flags() | Qt::ItemIsUserCheckable | Qt::ItemIsAutoTristate);
        catItem->setText(0, cat.name);
        catItem->setText(1, cat.description);
        catItem->setCheckState(0, cat.defaultSelected ? Qt::Checked : Qt::Unchecked);

        for (const WhitelistEntry &entry : cat.entries) {
            const int poolIdx = m_entryPool.size();
            m_entryPool.append(entry);

            auto child = new QTreeWidgetItem(catItem);
            child->setFlags(child->flags() | Qt::ItemIsUserCheckable);
            child->setText(0, entry.name);
            child->setText(1, entry.path);
            child->setText(2, entry.isWildcard ? tr("Wildcard") : tr("Exact"));
            child->setData(0, EntryIndexRole, poolIdx);
            child->setCheckState(0, cat.defaultSelected ? Qt::Checked : Qt::Unchecked);
        }

        if (cat.defaultSelected) {
            catItem->setExpanded(true);
        }
    }
}

void WhitelistImportDialog::populateLocalScanTree()
{
    QSignalBlocker blocker(m_localTree);
    m_localTree->clear();

    addLocalGroup(tr("Windows Defender Firewall Allowed Apps"),
            WhitelistManager::scanWindowsFirewallAllowedApps());
    addLocalGroup(tr("Active Network Processes"), WhitelistManager::scanActiveNetworkApps());
    addLocalGroup(tr("Installed Programs"), WhitelistManager::scanInstalledApps());

    updateSelectionSummary();
}

void WhitelistImportDialog::addLocalGroup(
        const QString &title, const QVector<WhitelistEntry> &entries)
{
    auto groupItem = new QTreeWidgetItem(m_localTree);
    groupItem->setFlags(groupItem->flags() | Qt::ItemIsUserCheckable | Qt::ItemIsAutoTristate);
    groupItem->setText(0, QString("%1 (%2)").arg(title).arg(entries.size()));
    groupItem->setCheckState(0, Qt::Unchecked);

    for (const WhitelistEntry &entry : entries) {
        const int poolIdx = m_entryPool.size();
        m_entryPool.append(entry);

        auto child = new QTreeWidgetItem(groupItem);
        child->setFlags(child->flags() | Qt::ItemIsUserCheckable);
        child->setText(0, entry.name);
        child->setText(1, entry.path);
        child->setText(2, signatureDisplayText(entry));
        child->setData(0, EntryIndexRole, poolIdx);
        child->setCheckState(0, Qt::Unchecked);
    }

    groupItem->setExpanded(!entries.isEmpty());
}

void WhitelistImportDialog::selectAllSignedLocal()
{
    QSignalBlocker blocker(m_localTree);
    for (int i = 0; i < m_localTree->topLevelItemCount(); ++i) {
        QTreeWidgetItem *group = m_localTree->topLevelItem(i);
        int checkedCount = 0;
        for (int j = 0; j < group->childCount(); ++j) {
            QTreeWidgetItem *child = group->child(j);
            const int idx = child->data(0, EntryIndexRole).toInt();
            if (idx >= 0 && idx < m_entryPool.size() && m_entryPool[idx].isSignatureValid) {
                child->setCheckState(0, Qt::Checked);
                ++checkedCount;
            }
        }
        if (group->childCount() > 0) {
            group->setCheckState(0,
                    checkedCount == group->childCount()
                            ? Qt::Checked
                            : (checkedCount > 0 ? Qt::PartiallyChecked : Qt::Unchecked));
        }
    }
    updateSelectionSummary();
}

void WhitelistImportDialog::collectFromTree(
        const QTreeWidget *tree, QVector<WhitelistEntry> &out) const
{
    if (!tree)
        return;

    for (int i = 0; i < tree->topLevelItemCount(); ++i) {
        const QTreeWidgetItem *group = tree->topLevelItem(i);
        for (int j = 0; j < group->childCount(); ++j) {
            const QTreeWidgetItem *child = group->child(j);
            if (child->checkState(0) != Qt::Checked)
                continue;

            const QVariant v = child->data(0, EntryIndexRole);
            if (!v.isValid())
                continue;

            const int idx = v.toInt();
            if (idx >= 0 && idx < m_entryPool.size()) {
                out.append(m_entryPool[idx]);
            }
        }
    }
}

QVector<WhitelistEntry> WhitelistImportDialog::collectSelectedEntries() const
{
    QVector<WhitelistEntry> selected;
    collectFromTree(m_presetsTree, selected);
    collectFromTree(m_localTree, selected);
    return selected;
}

void WhitelistImportDialog::updateSelectionSummary()
{
    const int count = collectSelectedEntries().size();
    m_labelSummary->setText(tr("Selected: %1 program(s)").arg(count));
    m_btImport->setEnabled(count > 0);
}

void WhitelistImportDialog::importSelected()
{
    const QVector<WhitelistEntry> selected = collectSelectedEntries();
    if (selected.isEmpty())
        return;

    const int added = WhitelistManager::importEntries(confAppManager(), selected);
    windowManager()->showInfoBox(
            tr("Imported %1 new program(s) into the whitelist (%2 skipped as already configured).")
                    .arg(added)
                    .arg(selected.size() - added),
            tr("Import Whitelist"));

    accept();
}
