#include <cassert>
#include "MtkScanCache.hpp"

int main() {
    MtkScanCache scan{};
    assert(!scan.deferConnectedSweep(1000, true));

    // 64 packets across the one-second sample window marks the link busy.
    scan.sample(1000, 0);
    scan.sample(2000, 64);
    assert(scan.deferConnectedSweep(2000, true));
    assert(scan.deferConnectedSweep(4499, true));
    assert(!scan.deferConnectedSweep(4500, true));

    // An unassociated scan must not be delayed by stale traffic history.
    assert(!scan.deferConnectedSweep(2000, false));

    MtkScanCache quiet{};
    quiet.sample(1000, 0);
    quiet.sample(2000, 63);
    assert(!quiet.deferConnectedSweep(2000, true));

    const uint8_t channels[] = {9, 10, 11, 144, 157, 161, 165};
    const uint32_t restrictions[] = {0, 0, 0, CHAN_RADAR, 0, 0, 0};
    MtkLegacyScanPlan plan;
    mtk_scan_channel_set five{};
    for (unsigned i = 4; i < 7; ++i) mtk_scan_add(&five, 2, channels[i]);
    assert(plan.select(five, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Active));
    assert(plan.atMostThreeChannels() && plan.count == 3 && plan.two == 0);
    assert(!plan.select(five, channels, restrictions, 7, 3, false, MtkLegacyScanMode::Active));
    mtk_scan_channel_set mixed{};
    mtk_scan_add(&mixed, 1, 9);
    mtk_scan_add(&mixed, 1, 10);
    mtk_scan_add(&mixed, 2, 157);
    assert(plan.select(mixed, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Active));
    assert(plan.atMostThreeChannels() && plan.count == 3 && plan.two == 2);
    assert(plan.primary[0] == 9 && plan.primary[1] == 10 && plan.primary[2] == 157);
    mtk_scan_add(&mixed, 1, 11);
    assert(plan.select(mixed, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Active));
    assert(!plan.atMostThreeChannels());
    mtk_scan_add(&five, 2, 144);
    assert(!plan.select(five, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Active));
    assert(!plan.select(five, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Restricted));
    assert(plan.select(five, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Restricted, true));
    assert(!plan.atMostThreeChannels());
    mtk_scan_channel_set dfs{};
    mtk_scan_add(&dfs, 2, 144);
    assert(!plan.select(dfs, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Active));
    assert(plan.select(dfs, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Restricted));
    mtk_scan_channel_set activeOnly{};
    mtk_scan_add(&activeOnly, 2, 157);
    assert(!plan.select(activeOnly, channels, restrictions, 7, 3, true, MtkLegacyScanMode::Restricted, true));

    MtkScanCache::Partial partial{};
    assert(partial.homeResult(true, 1000, 1000) == -1);
    partial.returnAt = 1000;
    assert(partial.homeResult(false, 1200, 1100) == -1);
    assert(partial.homeResult(true, 999, 999) == -1);
    assert(partial.homeResult(true, 1100, 999) == 0);
    assert(partial.homeResult(true, 1100, 1101) == 0);
    assert(partial.homeResult(true, 1100, 1001) == 1);
    assert(partial.homeResult(true, 2000, 1001) == -1);

    // Missing coverage is still a failure after the fresh home beacon.
    // A failed sweep first waits for the same home-return proof.
    partial.yieldedHome = true;
    assert(partial.homeResult(true, 1100, 999) == 0);
    assert(partial.homeResult(true, 1100, 1001) == -1);
    partial.scanCovered = true;
    assert(partial.homeResult(true, 1100, 1001) == 1);
}
