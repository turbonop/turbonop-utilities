; Functions that run before main, by priority, listed in another order (see
; build.cmd), assembled by opt.

source_filename = "constructors.ll"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@guard = global i32 0
@llvm.global_ctors = appending global [4 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @last, ptr null }, { i32, ptr, ptr } { i32 101, ptr @first, ptr null }, { i32, ptr, ptr } { i32 101, ptr @also_first, ptr @guard }, { i32, ptr, ptr } { i32 0, ptr @very_first, ptr null }]

define internal void @last() {
  call void @first()
  ret void
}

define internal void @first() {
  store i32 1, ptr @guard
  ret void
}

define internal void @also_first() {
  ret void
}

define internal void @very_first() {
  ret void
}

define i32 @main() {
  ret i32 0
}
