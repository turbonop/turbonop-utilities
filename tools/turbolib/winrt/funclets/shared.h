// Two overloads of one constructor, each with an EH funclet (dtor$0) of
// the same name in the PDB: `Box::Box'::`1'::dtor$0.
#include <string>
struct Box {
    std::string a, b;
    Box(const char* s) : a(s), b(s) {}
    Box(const char* s, int n) : a(s), b(std::to_string(n)) {}
};
