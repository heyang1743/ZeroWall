#pragma once

#include <googletest.h>

#include <engine/telemetry/etwmonitor.h>
#include <util/net/netformatutil.h>

class TelemetryTest : public Test
{
};

TEST_F(TelemetryTest, etwMonitorAggregatesTrafficAndClosesFlows)
{
    EtwMonitor mon;

    EtwFlowKey key;
    key.isIPv6 = false;
    key.ipProto = 6;
    key.pid = 4242;
    key.localPort = 51000;
    key.remotePort = 443;
    key.localIp.v4 = NetFormatUtil::textToIp4("192.168.1.10");
    key.remoteIp.v4 = NetFormatUtil::textToIp4("93.184.216.34");

    mon.recordTraffic(key, 1200, /*inbound=*/false, /*isConnect=*/false, /*isDisconnect=*/false);
    mon.recordTraffic(key, 3500, /*inbound=*/true, /*isConnect=*/false, /*isDisconnect=*/false);
    mon.recordTraffic(key, 800, /*inbound=*/false, /*isConnect=*/false, /*isDisconnect=*/false);

    const EtwTrafficSnapshot snap1 = mon.takeTrafficSnapshot();
    ASSERT_EQ(snap1.procDeltas.size(), 1);
    ASSERT_EQ(snap1.procDeltas[0].pid, 4242u);
    ASSERT_EQ(snap1.procDeltas[0].inBytes, 3500u);
    ASSERT_EQ(snap1.procDeltas[0].outBytes, 2000u);

    ASSERT_EQ(snap1.flowDeltas.size(), 1);
    ASSERT_TRUE(snap1.flowDeltas[0].isNew);
    ASSERT_EQ(snap1.flowDeltas[0].inBytes, 3500u);
    ASSERT_EQ(snap1.flowDeltas[0].outBytes, 2000u);
    ASSERT_TRUE(snap1.closedFlows.isEmpty());

    // Second tick without new bytes produces empty deltas
    const EtwTrafficSnapshot snapIdle = mon.takeTrafficSnapshot();
    ASSERT_TRUE(snapIdle.procDeltas.isEmpty());
    ASSERT_TRUE(snapIdle.flowDeltas.isEmpty());

    // Disconnect closes the flow and reports final bytes
    mon.recordTraffic(key, 500, /*inbound=*/true, /*isConnect=*/false, /*isDisconnect=*/true);
    const EtwTrafficSnapshot snapClose = mon.takeTrafficSnapshot();
    ASSERT_EQ(snapClose.closedFlows.size(), 1);
    ASSERT_EQ(snapClose.closedFlows[0].flowId, snap1.flowDeltas[0].flowId);
    ASSERT_EQ(snapClose.closedFlows[0].inBytes, 500u);
}

TEST_F(TelemetryTest, etwMonitorRemoveProcessClosesAllItsFlows)
{
    EtwMonitor mon;

    EtwFlowKey k1;
    k1.ipProto = 6;
    k1.pid = 1001;
    k1.localPort = 50001;
    k1.remotePort = 80;

    EtwFlowKey k2 = k1;
    k2.localPort = 50002;

    mon.recordTraffic(k1, 100, false, false, false);
    mon.recordTraffic(k2, 200, true, false, false);
    (void) mon.takeTrafficSnapshot();

    mon.removeProcess(1001);
    const EtwTrafficSnapshot snap = mon.takeTrafficSnapshot();
    ASSERT_EQ(snap.closedFlows.size(), 2);
}
