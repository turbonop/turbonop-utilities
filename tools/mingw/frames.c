/* The other half of unwound.exe: two functions with frames. */

__attribute__((noinline)) int spread(int *values, int count) {
  int sum = 0;
  for (volatile int i = 0; i < count; ++i)
    sum += values[i];
  return sum;
}

int fill(char *buffer, int size) {
  int values[16];
  for (int i = 0; i < 16; ++i)
    values[i] = i * size;
  buffer[17] = (char)values[size & 15];
  return spread(values, 16);
}
