// Stands for the C++ runtime, for itanium.cpp: the classes of its type
// information, of which only the tables' addresses matter, and what a pure
// virtual function's slot holds. (Built without type information.)

namespace __cxxabiv1 {

struct __class_type_info {
    virtual int kind() const;
};
struct __si_class_type_info {
    virtual int kind() const;
};
struct __vmi_class_type_info {
    virtual int kind() const;
};

int __class_type_info::kind() const { return 1; }
int __si_class_type_info::kind() const { return 2; }
int __vmi_class_type_info::kind() const { return 3; }

}  // namespace __cxxabiv1

extern "C" void __cxa_pure_virtual() {
    for (;;) {
    }
}
