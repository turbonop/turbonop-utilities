/* A PE image with DWARF that has what the headers locate, too: .pdata (its
   functions have frames), .reloc (a pointer), and more zeroed data than
   its .data has room for in the file. (With
   frames.c.) */

int fill(char *buffer, int size);

int zeroed[256];
int *pointer = &zeroed[3];

int start(void) {
  char buffer[200];
  *pointer = fill(buffer, sizeof(buffer));
  return buffer[17] + zeroed[3];
}
