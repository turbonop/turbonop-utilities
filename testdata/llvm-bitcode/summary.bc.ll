; ModuleID = 'summary.bc'
source_filename = "summary.ll"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@state = hidden global i32 0, !guid !0
@only_written = internal global i32 0, !guid !1
@only_read = internal global i32 3, !guid !2
@"\01odd" = common global i32 0, !guid !3
@0 = private constant i32 1, !guid !4

define void @hot() !guid !20 {
  ret void
}

define void @last() !guid !21 {
  ret void
}

define protected void @cold() !guid !22 {
  ret void
}

define available_externally void @copied() !guid !23 {
  ret void
}

define void @caller(i1 %c, ptr %pointer) !prof !24 !guid !25 {
  br i1 %c, label %a, label %b, !prof !26

a:                                                ; preds = %0
  call void @hot()
  call void @hot()
  store i32 1, ptr @only_written, align 4
  br label %e

b:                                                ; preds = %0
  call void @cold()
  call void @copied()
  %v = load volatile i32, ptr @only_read, align 4
  %w = load i32, ptr @only_read, align 4
  store i32 %w, ptr @state, align 4
  call void %pointer(), !callees !27
  br label %e

e:                                                ; preds = %b, %a
  ret void
}

!llvm.module.flags = !{!5, !19}

!0 = !{i64 7734986962710221726}
!1 = !{i64 -202309017799880180}
!2 = !{i64 -8553357961161281337}
!3 = !{i64 8131370102067213986}
!4 = !{i64 6486848847237645308}
!5 = !{i32 1, !"ProfileSummary", !6}
!6 = !{!7, !8, !9, !10, !11, !12, !13, !14}
!7 = !{!"ProfileFormat", !"InstrProf"}
!8 = !{!"TotalCount", i64 10000}
!9 = !{!"MaxCount", i64 1000}
!10 = !{!"MaxInternalCount", i64 1}
!11 = !{!"MaxFunctionCount", i64 1000}
!12 = !{!"NumCounts", i64 3}
!13 = !{!"NumFunctions", i64 3}
!14 = !{!"DetailedSummary", !15}
!15 = !{!16, !17, !18}
!16 = !{i32 10000, i64 100, i32 1}
!17 = !{i32 999000, i64 100, i32 1}
!18 = !{i32 999999, i64 1, i32 2}
!19 = !{i32 1, !"EnableSplitLTOUnit", i32 0}
!20 = !{i64 1234}
!21 = !{i64 -8649923498575348328}
!22 = !{i64 -6778568560291945099}
!23 = !{i64 5291164222132428716}
!24 = !{!"function_entry_count", i64 1000}
!25 = !{i64 -1768971689307247648}
!26 = !{!"branch_weights", i32 1000, i32 1}
!27 = !{ptr @hot, ptr @last}

^0 = module: (path: "summary.bc", hash: (106453994, 4137566302, 4238797661, 1282891684, 3167815809))
^1 = gv: (name: "hot", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1))) ; guid = 1234
^2 = gv: (name: "copied", summaries: (function: (module: ^0, flags: (linkage: available_externally, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1))) ; guid = 5291164222132428716
^3 = gv: (guid: 6486848847237645308, summaries: (variable: (module: ^0, flags: (linkage: private, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1))))
^4 = gv: (name: "state", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: hidden, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 7734986962710221726
^5 = gv: (name: "\01odd", summaries: (variable: (module: ^0, flags: (linkage: common, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 0)))) ; guid = 8131370102067213986
^6 = gv: (name: "last", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1))) ; guid = 9796820575134203288
^7 = gv: (name: "only_read", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 9893386112548270279
^8 = gv: (name: "cold", summaries: (function: (module: ^0, flags: (linkage: external, visibility: protected, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1))) ; guid = 11668175513417606517
^9 = gv: (name: "caller", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 13, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0), calls: ((callee: ^1, hotness: hot, indirect: 1), (callee: ^8, hotness: cold), (callee: ^2, hotness: cold), (callee: ^6, indirect: 1)), refs: (^7, writeonly ^10, writeonly ^4)))) ; guid = 16677772384402303968
^10 = gv: (name: "only_written", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 18244435055909671436
^11 = blockcount: 0
