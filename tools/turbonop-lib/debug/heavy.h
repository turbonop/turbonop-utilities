// Types and inline functions that the external-PCH fixtures' users define
// after their PCH (external-pch.cmd): records the users share among
// themselves but not with their PCH, and COMDATs they fold.
#pragma once

namespace heavy {
template <int N> struct Layer {
  int values[N];
  Layer<N - 1> inner;
  int sum() const {
    int s = 0;
    for (int i = 0; i < N; ++i)
      s += values[i];
    return s + inner.sum();
  }
  int depth() const { return N + inner.depth(); }
  void fill(int v) {
    for (int i = 0; i < N; ++i)
      values[i] = v + i;
    inner.fill(v * 2);
  }
};
template <> struct Layer<0> {
  int sum() const { return 0; }
  int depth() const { return 0; }
  void fill(int) {}
};
inline int total(int v) {
  Layer<24> l;
  l.fill(v);
  return l.sum() + l.depth();
}
} // namespace heavy
