; ModuleID = 'vtables.bc'
source_filename = "R:\\tools\\llvm-bitcode\\vtables.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@_ZTV4Base = dso_local local_unnamed_addr constant { [6 x ptr] } { [6 x ptr] [ptr null, ptr @_ZTI4Base, ptr @_ZN4Base1aEi, ptr @_ZN4Base1bEi, ptr @_ZN4BaseD1Ev, ptr @_ZN4BaseD0Ev] }, align 8, !type !0, !type !1, !type !2, !guid !3
@_ZTI4Base = dso_local constant { ptr, ptr } { ptr getelementptr inbounds (i8, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 16), ptr @_ZTS4Base }, align 8, !guid !4
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS4Base = dso_local constant [6 x i8] c"4Base\00", align 1, !guid !5

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef i32 @_ZN4Base1aEi(ptr nofree nonnull readnone align 8 captures(none) %0, i32 noundef returned %1) unnamed_addr #0 align 2 !guid !18 {
  ret i32 %1
}

; Function Attrs: mustprogress uwtable
define dso_local noundef i32 @_Z5callsP4Basei(ptr noundef %0, i32 noundef %1) local_unnamed_addr #1 !guid !19 {
  %3 = load ptr, ptr %0, align 8, !tbaa !20
  %4 = tail call i1 @llvm.public.type.test(ptr %3, metadata !"_ZTS4Base")
  tail call void @llvm.assume(i1 %4)
  %5 = load ptr, ptr %3, align 8
  %6 = tail call noundef i32 %5(ptr noundef nonnull align 8 dereferenceable(8) %0, i32 noundef 7)
  %7 = load ptr, ptr %0, align 8, !tbaa !20
  %8 = tail call i1 @llvm.public.type.test(ptr %7, metadata !"_ZTS4Base")
  tail call void @llvm.assume(i1 %8)
  %9 = getelementptr inbounds nuw i8, ptr %7, i64 8
  %10 = load ptr, ptr %9, align 8
  %11 = tail call noundef i32 %10(ptr noundef nonnull align 8 dereferenceable(8) %0, i32 noundef %1)
  %12 = add nsw i32 %11, %6
  ret i32 %12
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare i1 @llvm.public.type.test(ptr, metadata) #2

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(inaccessiblemem: write)
declare void @llvm.assume(i1 noundef) #3

declare noundef i32 @_ZN4Base1bEi(ptr noundef nonnull align 8 dereferenceable(8), i32 noundef) unnamed_addr #4

; Function Attrs: nounwind
declare void @_ZN4BaseD1Ev(ptr noundef nonnull align 8 dead_on_return(8) dereferenceable(8)) unnamed_addr #5

; Function Attrs: nounwind
declare void @_ZN4BaseD0Ev(ptr noundef nonnull align 8 dereferenceable(8)) unnamed_addr #5

attributes #0 = { mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { mustprogress uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #2 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #3 = { nocallback nofree nosync nounwind willreturn memory(inaccessiblemem: write) }
attributes #4 = { "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { nounwind "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!6, !7, !8, !9, !10, !11}
!llvm.ident = !{!12}
!llvm.errno.tbaa = !{!13}

!0 = !{i64 16, !"_ZTS4Base"}
!1 = !{i64 16, !"_ZTSM4BaseFiiE.virtual"}
!2 = !{i64 24, !"_ZTSM4BaseFiiE.virtual"}
!3 = !{i64 1960855528937986108}
!4 = !{i64 -5089403167140593938}
!5 = !{i64 2370067920813235120}
!6 = !{i32 2, !"debugger-tuning", !"gdb"}
!7 = !{i32 1, !"Virtual Function Elim", i32 0}
!8 = !{i32 8, !"PIC Level", i32 2}
!9 = !{i32 7, !"PIE Level", i32 2}
!10 = !{i32 7, !"uwtable", i32 2}
!11 = !{i32 1, !"EnableSplitLTOUnit", i32 0}
!12 = !{!"clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)"}
!13 = !{!14, !15, i64 0}
!14 = !{!"__libc_errno", !15, i64 0}
!15 = !{!"int", !16, i64 0}
!16 = !{!"omnipotent char", !17, i64 0}
!17 = !{!"Simple C++ TBAA"}
!18 = !{i64 -7836489662519849389}
!19 = !{i64 -8717651497194899324}
!20 = !{!21, !21, i64 0}
!21 = !{!"vtable pointer", !17, i64 0}

^0 = module: (path: "vtables.bc", hash: (3968710145, 171588381, 438170800, 4085211769, 1924327935))
^1 = gv: (name: "_ZTV4Base", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1, vcall_visibility: 0), vTableFuncs: ((virtFunc: ^7, offset: 16), (virtFunc: ^8, offset: 24), (virtFunc: ^2, offset: 32), (virtFunc: ^4, offset: 40)), refs: (^9, ^7, ^8, ^2, ^4)))) ; guid = 1960855528937986108
^2 = gv: (name: "_ZN4BaseD1Ev") ; guid = 2182967708603482258
^3 = gv: (name: "_ZTS4Base", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 2370067920813235120
^4 = gv: (name: "_ZN4BaseD0Ev") ; guid = 5885442962943190195
^5 = gv: (name: "llvm.assume") ; guid = 6385187066495850096
^6 = gv: (name: "_Z5callsP4Basei", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 13, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0), typeIdInfo: (typeTestAssumeVCalls: (vFuncId: (guid: 2370067920813235120, offset: 8)), typeTestAssumeConstVCalls: ((vFuncId: (guid: 2370067920813235120, offset: 0), args: (7))))))) ; guid = 9729092576514652292
^7 = gv: (name: "_ZN4Base1aEi", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 10610254411189702227
^8 = gv: (name: "_ZN4Base1bEi") ; guid = 10784586483488708731
^9 = gv: (name: "_ZTI4Base", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1), refs: (^11, ^3)))) ; guid = 13357340906568957678
^10 = gv: (name: "llvm.public.type.test") ; guid = 14307993269392263322
^11 = gv: (name: "_ZTVN10__cxxabiv117__class_type_infoE") ; guid = 16105443863886496782
^12 = typeidCompatibleVTable: (name: "_ZTS4Base", summary: ((offset: 16, ^1))) ; guid = 2370067920813235120
^13 = typeidCompatibleVTable: (name: "_ZTSM4BaseFiiE.virtual", summary: ((offset: 16, ^1), (offset: 24, ^1))) ; guid = 13143883320493117318
^14 = blockcount: 0
