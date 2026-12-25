// A C++/CLI program: a managed class, native functions, a native class used
// from managed code, and each calling the other.

using namespace System;

namespace Native
{
    struct Shape
    {
        virtual int Area() const = 0;
        virtual ~Shape() {}
    };

    struct Square : Shape
    {
        explicit Square(int side) : side(side) {}
        int Area() const override { return side * side; }
        int side;
    };
}

#pragma managed(push, off)
__declspec(noinline) int CountLetters(const char* text)
{
    int count = 0;
    for (; *text; ++text)
        count += (*text >= 'a' && *text <= 'z');
    return count;
}

int nativeTable[] = {2, 3, 5, 7, 11, 13};

__declspec(dllexport) int SumTable()
{
    int sum = 0;
    for (int n : nativeTable)
        sum += n;
    return sum + CountLetters("native");
}
#pragma managed(pop)

// Managed code of a native signature: native code may call it.
int Twice(int n) { return 2 * n; }

#pragma managed(push, off)
int CallsBack(int n) { return Twice(n) + Twice(n + 1); }
#pragma managed(pop)

public ref class Counter
{
public:
    Counter() : shape(new Native::Square(3)) {}
    ~Counter() { this->!Counter(); }
    !Counter() { delete shape; shape = nullptr; }
    property int Total { int get() { return SumTable() + shape->Area(); } }
    int Count(String^ text) { return text->Length + CallsBack(1); }
private:
    Native::Shape* shape;
};

int main(array<String^>^ args)
{
    Counter counter;
    Console::WriteLine(counter.Total + counter.Count("managed"));
    return 0;
}
