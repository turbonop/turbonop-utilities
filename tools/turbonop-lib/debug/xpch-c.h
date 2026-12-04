// External PCH C: a large type graph that its users (xc1.cpp, xc2.cpp)
// each reach whole while defining almost nothing of their own, so that
// sharing their types costs the library the PCH's records and saves next
// to nothing: an unprofitable PCH.
#pragma once
namespace big {
template <int N> struct Chain {
  Chain<N - 1> prev;
  double weights[N];
  long long tag;
};
template <> struct Chain<0> {
  int end;
};
struct Top {
  Chain<120> chain;
  int x;
};
} // namespace big
