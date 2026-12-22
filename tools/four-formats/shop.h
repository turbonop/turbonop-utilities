// SPDX-License-Identifier: Apache-2.0
// The program that is built in all four formats (build.cmd). What is in it
// is what hexcavator's commands find; tests/it/four_formats.rs says what
// each must say of it, whatever the format.
#pragma once

#define NOINLINE __attribute__((noinline))
#define KEEP __attribute__((used))

#ifdef V2
#define SCRATCH_SIZE 8192
#else
#define SCRATCH_SIZE 4096
#endif

namespace shop {

// Two holes: 3 bytes after `gift`, 7 after `rush`.
struct Order {
  bool gift;
  int count;
  double price;
  bool rush;
  long long number;
};

enum class Color : int { Red, Green = 5, Blue };

class Shape {
public:
  virtual int area() const = 0;
  virtual int sides() const { return 0; }
  Color color = Color::Green;
};

class Square : public Shape {
public:
  explicit Square(int side) : side(side) {}
  int area() const override;
  int sides() const override;
  int side;
};

// A second base with virtual functions: a class with two tables.
class Priced {
public:
  virtual int price() const { return 3; }
  virtual int discount() const = 0;
  int currency = 1;
};

class Circle : public Shape, public Priced {
public:
  explicit Circle(int radius) : radius(radius) {}
  int area() const override;
  int discount() const override;
  int radius;
};

// Inlined wherever it is called.
__attribute__((always_inline)) inline int clamp(int value, int low, int high) {
  if (value < low)
    return low * 3 + value;
  if (value > high)
    return high * 5 - value;
  return value;
}

template <typename T> NOINLINE T largest(const T *values, int count) {
  T best = values[0];
  for (int i = 1; i < count; i++)
    if (values[i] > best)
      best = values[i];
  return best;
}

int total(const Order &order);
int measure(const Shape &shape);
int charge(const Priced &priced);

} // namespace shop
