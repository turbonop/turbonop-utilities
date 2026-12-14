// A program of the external-PCH fixtures' users, for linking against
// their library (external-pch.cmd's link evidence).
int use_xa1(int);
int use_xa2(int);
int use_xa3(int);
long long use_xb1(int);
long long use_xb2(int);
namespace big { struct Top; }
int use_xc1(big::Top *);
int use_xc2(big::Top *);
int main(int argc, char **) {
  long long r = use_xa1(argc) + use_xa2(argc) + use_xa3(argc);
  r += use_xb1(argc) + use_xb2(argc);
  r += use_xc1(nullptr) * 0 + use_xc2(nullptr) * 0;
  return static_cast<int>(r & 0x7f);
}
