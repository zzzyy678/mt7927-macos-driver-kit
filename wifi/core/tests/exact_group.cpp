#include "MtkPartialSubset.hpp"
#include <cassert>
int main() {
  unsigned hits = 0, n = 0;
  for (unsigned mask = 0; mask < (1u << 14); ++mask) {
    mtk_scan_channel_set s{};
    for (unsigned i=1; i<=14; ++i) if (mask & (1u << (i-1))) assert(mtk_scan_add(&s,1,i));
    const bool must = mask == ((1u << 0)|(1u << 5)|(1u << 10));
    const bool match = MtkPartialSubset::fieldGroup(&s,&n);
    if (match) {++hits;assert(n==3);}
    assert(must == match);
    assert(mtk_scan_add(&s,2,149));
    assert(!MtkPartialSubset::fieldGroup(&s,&n));
  }
  assert(hits==1 && !MtkPartialSubset::fieldGroup(nullptr,&n));
}
