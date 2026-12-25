; What a ThinLTO summary says of calls a profile counted, of variables only
; read or written, and of each linkage and visibility (see build.cmd),
; assembled by opt.

source_filename = "summary.ll"
target triple = "x86_64-unknown-linux-gnu"
@state = hidden global i32 0
@only_written = internal global i32 0
@only_read = internal global i32 3
define void @hot() !guid !17 { ret void }
define void @last() { ret void }
define protected void @cold() { ret void }
define available_externally void @copied() { ret void }
define void @caller(i1 %c, ptr %pointer) !prof !10 {
  br i1 %c, label %a, label %b, !prof !11
a:
  call void @hot()
  call void @hot()
  store i32 1, ptr @only_written
  br label %e
b:
  call void @cold()
  call void @copied()
  %v = load volatile i32, ptr @only_read
  %w = load i32, ptr @only_read
  store i32 %w, ptr @state
  call void %pointer(), !callees !16
  br label %e
e:
  ret void
}
@"\01odd" = common global i32 0
@0 = private constant i32 1
!llvm.module.flags = !{!0}
!0 = !{i32 1, !"ProfileSummary", !1}
!1 = !{!2, !3, !4, !5, !6, !7, !8, !9}
!2 = !{!"ProfileFormat", !"InstrProf"}
!3 = !{!"TotalCount", i64 10000}
!4 = !{!"MaxCount", i64 1000}
!5 = !{!"MaxInternalCount", i64 1}
!6 = !{!"MaxFunctionCount", i64 1000}
!7 = !{!"NumCounts", i64 3}
!8 = !{!"NumFunctions", i64 3}
!9 = !{!"DetailedSummary", !12}
!10 = !{!"function_entry_count", i64 1000}
!11 = !{!"branch_weights", i32 1000, i32 1}
!12 = !{!13, !14, !15}
!13 = !{i32 10000, i64 100, i32 1}
!16 = !{ptr @hot, ptr @last}
!17 = !{i64 1234}
!14 = !{i32 999000, i64 100, i32 1}
!15 = !{i32 999999, i64 1, i32 2}
