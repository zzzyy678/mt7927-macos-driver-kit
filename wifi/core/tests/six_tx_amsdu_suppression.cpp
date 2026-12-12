#include "../src/MtkTxAmsduGrant.hpp"
#include <assert.h>
#include <stdint.h>

int main() {
    MtkTxAmsduGrant grant{};
    assert(!grant.suppressGrantedTxDescriptor(true, 100));
    assert(grant.grantedTxd3(0, true, 100) == (1u << 5)); // default: preserve normal grant request
    assert(!grant.armHwAmsduSuppression(100, 1)); // no association authorization
    assert(!grant.suppressHwAmsdu);

    grant.association(true);
    grant.tid0 = true; // firmware's TID-0 grant observed
    assert(grant.armHwAmsduSuppression(100, 2));
    assert(grant.suppressHwAmsdu);
    assert(grant.suppressionRemainingMs(100) == 2000);
    assert(!grant.suppressGrantedTxDescriptor(false, 100)); // no effect off EHT160x2
    assert(grant.grantedTxd3(1u << 5, false, 100) == (1u << 5));
    assert(grant.suppressGrantedTxDescriptor(true, 100));   // positive control
    assert(grant.grantedTxd3((1u << 5) | (1u << 1), true, 100) == (1u << 1)); // clear only HW_AMSDU
    grant.noteSuppressedHwAmsduFrame();
    assert(grant.suppressedHwAmsduFrames == 1);
    assert(!grant.serviceHwAmsduSuppression(2099, true));
    assert(grant.suppressGrantedTxDescriptor(true, 2099));
    assert(grant.grantedTxd3(0, true, 2100) == (1u << 5)); // TX path enforces deadline even if tick is late
    assert(grant.serviceHwAmsduSuppression(2100, true)); // expiry is inclusive
    assert(!grant.suppressHwAmsdu);
    assert(!grant.suppressGrantedTxDescriptor(true, 2100));

    assert(grant.armHwAmsduSuppression(3000, 1));
    assert(grant.serviceHwAmsduSuppression(3001, false)); // association/radio eligibility lost
    assert(!grant.suppressHwAmsdu);
    assert(grant.armHwAmsduSuppression(4000, 1));
    grant.clear(); // firmware grant revoked or association torn down
    assert(!grant.suppressHwAmsdu && !grant.tid0);

    grant.association(true);
    grant.tid0 = true;
    assert(!grant.armHwAmsduSuppression(0xfffffff0u, 61)); // hard duration cap
    assert(grant.armHwAmsduSuppression(0xfffffff0u, 1));  // wrap-safe deadline
    assert(!grant.serviceHwAmsduSuppression(0x000003d7u, true));
    assert(grant.serviceHwAmsduSuppression(0x000003d8u, true));
    assert(!grant.suppressHwAmsdu);
    assert(grant.suppressedHwAmsduFrames == 1); // cumulative diagnostic survives reset
    return 0;
}
