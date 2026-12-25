; ModuleID = 'rare.bc'
source_filename = "rare.ll"
target datalayout = "e-p:64:64-p5:32:32-i64:64-i128:128-A5"

module asm
    "first:"
module asm(target_features: "+foo", target_cpu: "a\22cpu")
    "second:"
    "third:"
module asm(target_cpu: "other")
    "fourth:"
module asm
    "fifth:"

%struct.repeats = type { %struct.repeated, %struct.once, %struct.repeated }
%struct.once = type { i16 }
%struct.repeated = type { i8 }
%union.recorded = type { %struct.within }
%struct.within = type { i32 }
%struct.assigned = type { i32 }
%struct.listed = type { i16, i16 }

@buffer = global [4 x i32] zeroinitializer, align 4
@repeats = global %struct.repeats zeroinitializer, align 2

define void @allocations(i32 %n) {
  %one = alloca i32, align 4, addrspace(5)
  %many = alloca i64, i32 %n, align 8, addrspace(5)
  %flat = alloca i8, align 1
  store i32 1, ptr addrspace(5) %one, align 4
  ret void
}

define <vscale x 4 x i32> @splat_integer() {
  ret <vscale x 4 x i32> splat (i32 78)
}

define <vscale x 2 x double> @splat_float(<vscale x 2 x double> %v) {
  %sum = fadd <vscale x 2 x double> %v, splat (double 1.500000e+00)
  ret <vscale x 2 x double> %sum
}

define float @hundredth(float %x) {
  %y = fmul float %x, f0x3C23D70A
  ret float %y
}

define avr_intrcc  void @interrupt() {
  ret void
}

define avr_signalcc  void @signal() {
  ret void
}

define void @call_interrupt() {
  call avr_intrcc  void @interrupt()
  ret void
}

define i32 @without_a_subprogram(i32 %x) {
  %y = add i32 %x, 1, !dbg !4
  ret i32 %y
}

define void @recorded(i32 %x) !dbg !5 {
    #dbg_value(ptr getelementptr inbounds ([1 x %union.recorded], ptr @buffer, i32 0, i32 1), !10, !DIExpression(), !4)
    #dbg_assign(ptr null, !10, !DIExpression(), !11, ptr getelementptr inbounds ([1 x %struct.assigned], ptr @buffer, i32 0, i32 2), !DIExpression(), !4)
    #dbg_value(!DIArgList(ptr getelementptr inbounds ([1 x %struct.listed], ptr @buffer, i32 0, i32 3), i32 %x), !10, !DIExpression(DW_OP_LLVM_arg, 0, DW_OP_LLVM_arg, 1, DW_OP_plus, DW_OP_stack_value), !4)
    #dbg_value(i32 %x, !10, !DIExpression(), !4)
  ret void, !dbg !4
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "rare.c", directory: "/src")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !DILocation(line: 1, column: 1, scope: !5)
!5 = distinct !DISubprogram(name: "recorded", scope: !1, file: !1, line: 1, type: !6, scopeLine: 1, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !9)
!6 = !DISubroutineType(types: !7)
!7 = !{null, !8}
!8 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!9 = !{!10}
!10 = !DILocalVariable(name: "x", arg: 1, scope: !5, file: !1, line: 1, type: !8)
!11 = distinct !DIAssignID()
