#ifndef WFPBOOTFILTER_H
#define WFPBOOTFILTER_H

#include <QObject>

namespace WfpBootFilter {

bool registerBootFilters(bool bootFilter);
bool unregisterBootFilters();

}

#endif // WFPBOOTFILTER_H
