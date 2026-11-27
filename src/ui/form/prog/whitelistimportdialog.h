#ifndef WHITELISTIMPORTDIALOG_H
#define WHITELISTIMPORTDIALOG_H

#include <QDialog>
#include <QVector>

#include <engine/whitelist/whitelistmanager.h>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QPushButton)
QT_FORWARD_DECLARE_CLASS(QTabWidget)
QT_FORWARD_DECLARE_CLASS(QTreeWidget)
QT_FORWARD_DECLARE_CLASS(QTreeWidgetItem)

class WhitelistImportDialog : public QDialog
{
    Q_OBJECT

public:
    explicit WhitelistImportDialog(QWidget *parent = nullptr);

private:
    void setupUi();
    QWidget *setupPresetsTab();
    QWidget *setupLocalScanTab();

    void populatePresetsTree();
    void populateLocalScanTree();
    void addLocalGroup(const QString &title, const QVector<WhitelistEntry> &entries);

    void selectAllSignedLocal();
    void updateSelectionSummary();
    QVector<WhitelistEntry> collectSelectedEntries() const;
    void collectFromTree(const QTreeWidget *tree, QVector<WhitelistEntry> &out) const;
    void importSelected();

private:
    QTabWidget *m_tabs = nullptr;
    QTreeWidget *m_presetsTree = nullptr;
    QTreeWidget *m_localTree = nullptr;
    QPushButton *m_btRescan = nullptr;
    QPushButton *m_btSelectSigned = nullptr;
    QLabel *m_labelSummary = nullptr;
    QPushButton *m_btImport = nullptr;
    QPushButton *m_btCancel = nullptr;

    QVector<WhitelistEntry> m_entryPool;
};

#endif // WHITELISTIMPORTDIALOG_H
