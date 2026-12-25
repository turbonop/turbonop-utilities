// The bitcode fixtures' C++ types (see build.cmd): each kind of member, base,
// and hole a layout can have, and each kind of type a member can be of.

namespace shop {

enum Color { RED, GREEN = 5, BLUE = -3 };
enum class Level : unsigned char { LOW = 1, HIGH = 250 };

struct Empty {};

struct Item {
    virtual ~Item() {}
    virtual int price() const = 0;
    int id;
};

struct Tagged : Empty {
    char tag;
};

typedef unsigned long long Stamp;

struct Bits {
    unsigned kind : 3;
    unsigned : 2;
    unsigned state : 7;
    signed long long wide : 40;
    bool last : 1;
};

struct Book : Item, Tagged {
    int price() const override { return pages * 2; }
    static int count;
    short pages;
    Color color;
    Level level;
    Stamp printed;
    union {
        float weight;
        char raw[6];
    };
    struct {
        int width, height;
    } size;
    const char *const title = "book";
    Bits bits;
    int grid[2][3];
    int (*order)(const Book &, ...);
    int Item::*field;
    int (Item::*method)() const;
    volatile bool sold;
    wchar_t letter;
    char16_t letter16;
    long double precise;
    decltype(nullptr) nothing;
};

struct Left : virtual Item {
    int left;
};
struct Right : virtual Item {
    char right;
};
struct Both : Left, Right {
    int price() const override { return left + right; }
    double both;
};

template <typename T, int N> struct Shelf {
    T items[N];
    Shelf *next;
    unsigned char used;
};

struct Later;
struct Holder {
    Later *later;
    Shelf<Book *, 4> shelf;
    int length;
    char data[];
};

int Book::count = 7;
const Level lowest = Level::LOW;
Shelf<short, 3> spare;

namespace {
struct Hidden {
    long value;
    char mark;
};
} // namespace

int look(const Holder &h, Both *b, Hidden *hidden, Book &&book) {
    return h.shelf.used + b->left + static_cast<int>(hidden->value) + book.size.width +
           static_cast<int>(lowest);
}

int shop(Holder &h, Book *b) {
    Both both;
    both.id = both.left = 1;
    both.right = 2;
    Hidden hidden = {3, 4};
    Book book;
    book.size.width = b->id;
    return look(h, &both, &hidden, static_cast<Book &&>(book)) + spare.used;
}

} // namespace shop
