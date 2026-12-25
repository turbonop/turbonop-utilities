; ModuleID = 'layouts.bc'
source_filename = "R:\\tools\\llvm-bitcode\\layouts.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%"struct.shop::Shelf" = type { [3 x i16], ptr, i8 }

@_ZN4shop4Book5countE = dso_local local_unnamed_addr global i32 7, align 4, !dbg !0
@_ZN4shop5spareE = dso_local local_unnamed_addr global %"struct.shop::Shelf" zeroinitializer, align 8, !dbg !108

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(read, inaccessiblemem: none, target_mem: none) uwtable
define dso_local noundef range(i32 -2147483647, -2147483648) i32 @_ZN4shop4shopERNS_6HolderEPNS_4BookE(ptr nofree noundef nonnull readonly align 8 captures(none) dereferenceable(64) %0, ptr nofree noundef readonly captures(none) %1) local_unnamed_addr #0 personality ptr @__gxx_personality_v0 !dbg !178 {
    #dbg_assign(i1 poison, !209, !DIExpression(), !218, ptr poison, !DIExpression(), !219)
    #dbg_value(ptr poison, !220, !DIExpression(), !233)
    #dbg_value(ptr poison, !232, !DIExpression(), !233)
    #dbg_value(ptr %0, !207, !DIExpression(), !219)
    #dbg_value(ptr %1, !208, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 320, 64), !235, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 0, 64), !236, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 320, 64), !237, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 128, 64), !238, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 320, 64), !239, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 0, 64), !240, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 320, 64), !241, ptr poison, !DIExpression(), !219)
    #dbg_assign(ptr poison, !209, !DIExpression(DW_OP_LLVM_fragment, 128, 64), !242, ptr poison, !DIExpression(), !219)
    #dbg_assign(i32 1, !209, !DIExpression(DW_OP_LLVM_fragment, 64, 32), !243, ptr poison, !DIExpression(), !219)
    #dbg_assign(i8 2, !209, !DIExpression(DW_OP_LLVM_fragment, 192, 8), !244, ptr poison, !DIExpression(), !219)
    #dbg_value(i64 3, !210, !DIExpression(DW_OP_LLVM_fragment, 0, 64), !219)
    #dbg_value(i64 poison, !210, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !219)
    #dbg_value(ptr poison, !217, !DIExpression(DW_OP_LLVM_fragment, 0, 64), !219)
    #dbg_value(ptr poison, !217, !DIExpression(DW_OP_LLVM_fragment, 384, 64), !219)
  %3 = getelementptr inbounds nuw i8, ptr %1, i64 8, !dbg !245
  %4 = load i32, ptr %3, align 8, !dbg !246, !tbaa !247
    #dbg_value(i32 %4, !217, !DIExpression(DW_OP_LLVM_fragment, 320, 32), !219)
    #dbg_value(ptr %0, !230, !DIExpression(), !233)
    #dbg_value(ptr poison, !231, !DIExpression(), !233)
    #dbg_value(ptr undef, !220, !DIExpression(), !233)
    #dbg_value(ptr undef, !232, !DIExpression(), !233)
  %5 = getelementptr inbounds nuw i8, ptr %0, i64 48, !dbg !249
  %6 = load i8, ptr %5, align 8, !dbg !249, !tbaa !250
  %7 = zext i8 %6 to i32, !dbg !254
  %8 = load i8, ptr getelementptr inbounds nuw (i8, ptr @_ZN4shop5spareE, i64 16), align 8, !dbg !255, !tbaa !256
  %9 = zext i8 %8 to i32, !dbg !259
  %10 = add i32 %4, 5, !dbg !260
  %11 = add i32 %10, %7, !dbg !261
  %12 = add nsw i32 %11, %9, !dbg !262
  ret i32 %12, !dbg !263
}

declare i32 @__gxx_personality_v0(...)

attributes #0 = { mustprogress nofree norecurse nosync nounwind willreturn memory(read, inaccessiblemem: none, target_mem: none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.dbg.cu = !{!121}
!llvm.module.flags = !{!164, !165, !166, !167, !168, !169, !170, !171}
!llvm.ident = !{!172}
!llvm.errno.tbaa = !{!173}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "count", linkageName: "_ZN4shop4Book5countE", scope: !2, file: !3, line: 83, type: !4, isLocal: false, isDefinition: true, declaration: !5)
!2 = !DINamespace(name: "shop", scope: null)
!3 = !DIFile(filename: "R:\\tools\\llvm-bitcode\\layouts.cpp", directory: "", checksumkind: CSK_MD5, checksum: "4feba601c9fc665aea4831849336f651")
!4 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!5 = !DIDerivedType(tag: DW_TAG_variable, name: "count", scope: !6, file: !3, line: 33, baseType: !4, flags: DIFlagStaticMember)
!6 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Book", scope: !2, file: !3, line: 31, size: 1408, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !7, vtableHolder: !9, identifier: "_ZTSN4shop4BookE")
!7 = !{!8, !26, !5, !34, !36, !42, !48, !51, !60, !65, !69, !79, !84, !90, !92, !94, !96, !98, !100, !102, !104}
!8 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !6, baseType: !9, extraData: i32 0)
!9 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Item", scope: !2, file: !3, line: 11, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !10, vtableHolder: !9, identifier: "_ZTSN4shop4ItemE")
!10 = !{!11, !16, !17, !21}
!11 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Item", scope: !3, file: !3, baseType: !12, size: 64, flags: DIFlagArtificial)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "__vtbl_ptr_type", baseType: !14, size: 64)
!14 = !DISubroutineType(types: !15)
!15 = !{!4}
!16 = !DIDerivedType(tag: DW_TAG_member, name: "id", scope: !9, file: !3, line: 14, baseType: !4, size: 32, offset: 64)
!17 = !DISubprogram(name: "~Item", linkageName: "_ZN4shop4ItemD4Ev", scope: !9, file: !3, line: 12, type: !18, scopeLine: 12, containingType: !9, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual | DISPFlagOptimized)
!18 = !DISubroutineType(types: !19)
!19 = !{null, !20}
!20 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !9, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!21 = !DISubprogram(name: "price", linkageName: "_ZNK4shop4Item5priceEv", scope: !9, file: !3, line: 13, type: !22, scopeLine: 13, containingType: !9, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagPureVirtual | DISPFlagOptimized)
!22 = !DISubroutineType(types: !23)
!23 = !{!4, !24}
!24 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !25, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!25 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !9)
!26 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !6, baseType: !27, offset: 96, extraData: i32 0)
!27 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Tagged", scope: !2, file: !3, line: 17, size: 8, flags: DIFlagTypePassByValue, elements: !28, identifier: "_ZTSN4shop6TaggedE")
!28 = !{!29, !32}
!29 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !27, baseType: !30, extraData: i32 0)
!30 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Empty", scope: !2, file: !3, line: 9, size: 8, flags: DIFlagTypePassByValue, elements: !31, identifier: "_ZTSN4shop5EmptyE")
!31 = !{}
!32 = !DIDerivedType(tag: DW_TAG_member, name: "tag", scope: !27, file: !3, line: 18, baseType: !33, size: 8)
!33 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!34 = !DIDerivedType(tag: DW_TAG_member, name: "pages", scope: !6, file: !3, line: 34, baseType: !35, size: 16, offset: 112)
!35 = !DIBasicType(name: "short", size: 16, encoding: DW_ATE_signed)
!36 = !DIDerivedType(tag: DW_TAG_member, name: "color", scope: !6, file: !3, line: 35, baseType: !37, size: 32, offset: 128)
!37 = !DICompositeType(tag: DW_TAG_enumeration_type, name: "Color", scope: !2, file: !3, line: 6, baseType: !4, size: 32, elements: !38, identifier: "_ZTSN4shop5ColorE")
!38 = !{!39, !40, !41}
!39 = !DIEnumerator(name: "RED", value: 0)
!40 = !DIEnumerator(name: "GREEN", value: 5)
!41 = !DIEnumerator(name: "BLUE", value: -3)
!42 = !DIDerivedType(tag: DW_TAG_member, name: "level", scope: !6, file: !3, line: 36, baseType: !43, size: 8, offset: 160)
!43 = !DICompositeType(tag: DW_TAG_enumeration_type, name: "Level", scope: !2, file: !3, line: 7, baseType: !44, size: 8, flags: DIFlagEnumClass, elements: !45, identifier: "_ZTSN4shop5LevelE")
!44 = !DIBasicType(name: "unsigned char", size: 8, encoding: DW_ATE_unsigned_char)
!45 = !{!46, !47}
!46 = !DIEnumerator(name: "LOW", value: 1, isUnsigned: true)
!47 = !DIEnumerator(name: "HIGH", value: 250, isUnsigned: true)
!48 = !DIDerivedType(tag: DW_TAG_member, name: "printed", scope: !6, file: !3, line: 37, baseType: !49, size: 64, offset: 192)
!49 = !DIDerivedType(tag: DW_TAG_typedef, name: "Stamp", scope: !2, file: !3, line: 21, baseType: !50)
!50 = !DIBasicType(name: "unsigned long long", size: 64, encoding: DW_ATE_unsigned)
!51 = !DIDerivedType(tag: DW_TAG_member, scope: !6, file: !3, line: 38, baseType: !52, size: 64, offset: 256)
!52 = distinct !DICompositeType(tag: DW_TAG_union_type, scope: !6, file: !3, line: 38, size: 64, flags: DIFlagExportSymbols | DIFlagTypePassByValue, elements: !53, identifier: "_ZTSN4shop4BookUt_E")
!53 = !{!54, !56}
!54 = !DIDerivedType(tag: DW_TAG_member, name: "weight", scope: !52, file: !3, line: 39, baseType: !55, size: 32)
!55 = !DIBasicType(name: "float", size: 32, encoding: DW_ATE_float)
!56 = !DIDerivedType(tag: DW_TAG_member, name: "raw", scope: !52, file: !3, line: 40, baseType: !57, size: 48)
!57 = !DICompositeType(tag: DW_TAG_array_type, baseType: !33, size: 48, elements: !58)
!58 = !{!59}
!59 = !DISubrange(count: 6)
!60 = !DIDerivedType(tag: DW_TAG_member, name: "size", scope: !6, file: !3, line: 44, baseType: !61, size: 64, offset: 320)
!61 = distinct !DICompositeType(tag: DW_TAG_structure_type, scope: !6, file: !3, line: 42, size: 64, flags: DIFlagTypePassByValue, elements: !62, identifier: "_ZTSN4shop4BookUt0_E")
!62 = !{!63, !64}
!63 = !DIDerivedType(tag: DW_TAG_member, name: "width", scope: !61, file: !3, line: 43, baseType: !4, size: 32)
!64 = !DIDerivedType(tag: DW_TAG_member, name: "height", scope: !61, file: !3, line: 43, baseType: !4, size: 32, offset: 32)
!65 = !DIDerivedType(tag: DW_TAG_member, name: "title", scope: !6, file: !3, line: 45, baseType: !66, size: 64, offset: 384)
!66 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !67)
!67 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !68, size: 64)
!68 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !33)
!69 = !DIDerivedType(tag: DW_TAG_member, name: "bits", scope: !6, file: !3, line: 46, baseType: !70, size: 64, offset: 448)
!70 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Bits", scope: !2, file: !3, line: 23, size: 64, flags: DIFlagTypePassByValue, elements: !71, identifier: "_ZTSN4shop4BitsE")
!71 = !{!72, !74, !75, !77}
!72 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !70, file: !3, line: 24, baseType: !73, size: 3, flags: DIFlagBitField, extraData: i64 0)
!73 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!74 = !DIDerivedType(tag: DW_TAG_member, name: "state", scope: !70, file: !3, line: 26, baseType: !73, size: 7, offset: 5, flags: DIFlagBitField, extraData: i64 0)
!75 = !DIDerivedType(tag: DW_TAG_member, name: "wide", scope: !70, file: !3, line: 27, baseType: !76, size: 40, offset: 12, flags: DIFlagBitField, extraData: i64 0)
!76 = !DIBasicType(name: "long long", size: 64, encoding: DW_ATE_signed)
!77 = !DIDerivedType(tag: DW_TAG_member, name: "last", scope: !70, file: !3, line: 28, baseType: !78, size: 1, offset: 52, flags: DIFlagBitField, extraData: i64 0)
!78 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!79 = !DIDerivedType(tag: DW_TAG_member, name: "grid", scope: !6, file: !3, line: 47, baseType: !80, size: 192, offset: 512)
!80 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 192, elements: !81)
!81 = !{!82, !83}
!82 = !DISubrange(count: 2)
!83 = !DISubrange(count: 3)
!84 = !DIDerivedType(tag: DW_TAG_member, name: "order", scope: !6, file: !3, line: 48, baseType: !85, size: 64, offset: 704)
!85 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !86, size: 64)
!86 = !DISubroutineType(types: !87)
!87 = !{!4, !88, null}
!88 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !89, size: 64)
!89 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !6)
!90 = !DIDerivedType(tag: DW_TAG_member, name: "field", scope: !6, file: !3, line: 49, baseType: !91, size: 64, offset: 768)
!91 = !DIDerivedType(tag: DW_TAG_ptr_to_member_type, baseType: !4, size: 64, extraData: !9)
!92 = !DIDerivedType(tag: DW_TAG_member, name: "method", scope: !6, file: !3, line: 50, baseType: !93, size: 128, offset: 832)
!93 = !DIDerivedType(tag: DW_TAG_ptr_to_member_type, baseType: !22, size: 128, extraData: !9)
!94 = !DIDerivedType(tag: DW_TAG_member, name: "sold", scope: !6, file: !3, line: 51, baseType: !95, size: 8, offset: 960)
!95 = !DIDerivedType(tag: DW_TAG_volatile_type, baseType: !78)
!96 = !DIDerivedType(tag: DW_TAG_member, name: "letter", scope: !6, file: !3, line: 52, baseType: !97, size: 32, offset: 992)
!97 = !DIBasicType(name: "wchar_t", size: 32, encoding: DW_ATE_signed)
!98 = !DIDerivedType(tag: DW_TAG_member, name: "letter16", scope: !6, file: !3, line: 53, baseType: !99, size: 16, offset: 1024)
!99 = !DIBasicType(name: "char16_t", size: 16, encoding: DW_ATE_UTF)
!100 = !DIDerivedType(tag: DW_TAG_member, name: "precise", scope: !6, file: !3, line: 54, baseType: !101, size: 128, offset: 1152)
!101 = !DIBasicType(name: "long double", size: 128, encoding: DW_ATE_float)
!102 = !DIDerivedType(tag: DW_TAG_member, name: "nothing", scope: !6, file: !3, line: 55, baseType: !103, size: 64, offset: 1280)
!103 = !DIBasicType(tag: DW_TAG_unspecified_type, name: "decltype(nullptr)")
!104 = !DISubprogram(name: "price", linkageName: "_ZNK4shop4Book5priceEv", scope: !6, file: !3, line: 32, type: !105, scopeLine: 32, containingType: !6, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual | DISPFlagOptimized)
!105 = !DISubroutineType(types: !106)
!106 = !{!4, !107}
!107 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !89, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!108 = !DIGlobalVariableExpression(var: !109, expr: !DIExpression())
!109 = distinct !DIGlobalVariable(name: "spare", linkageName: "_ZN4shop5spareE", scope: !2, file: !3, line: 85, type: !110, isLocal: false, isDefinition: true)
!110 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Shelf<short, 3>", scope: !2, file: !3, line: 69, size: 192, flags: DIFlagTypePassByValue, elements: !111, templateParams: !118, identifier: "_ZTSN4shop5ShelfIsLi3EEE")
!111 = !{!112, !115, !117}
!112 = !DIDerivedType(tag: DW_TAG_member, name: "items", scope: !110, file: !3, line: 70, baseType: !113, size: 48)
!113 = !DICompositeType(tag: DW_TAG_array_type, baseType: !35, size: 48, elements: !114)
!114 = !{!83}
!115 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !110, file: !3, line: 71, baseType: !116, size: 64, offset: 64)
!116 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !110, size: 64)
!117 = !DIDerivedType(tag: DW_TAG_member, name: "used", scope: !110, file: !3, line: 72, baseType: !44, size: 8, offset: 128)
!118 = !{!119, !120}
!119 = !DITemplateTypeParameter(name: "T", type: !35)
!120 = !DITemplateValueParameter(name: "N", type: !4, value: i32 3)
!121 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !122, producer: "clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, enums: !123, retainedTypes: !15, globals: !124, splitDebugInlining: false, nameTableKind: None)
!122 = !DIFile(filename: "R:\\tools\\llvm-bitcode\\layouts.cpp", directory: "R:\\target\\fixtures\\llvm-bitcode", checksumkind: CSK_MD5, checksum: "4feba601c9fc665aea4831849336f651")
!123 = !{!37, !43}
!124 = !{!0, !108, !125, !150, !153, !158, !161}
!125 = !DIGlobalVariableExpression(var: !126, expr: !DIExpression())
!126 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTVN4shop4BothE", scope: !121, file: !3, type: !127, isLocal: false, isDefinition: true, declaration: !128, align: 64)
!127 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!128 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !129, file: !3, baseType: !127, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!129 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Both", scope: !2, file: !3, line: 64, size: 448, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !130, vtableHolder: !132, identifier: "_ZTSN4shop4BothE")
!130 = !{!131, !137, !143, !145}
!131 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !129, baseType: !132, extraData: i32 0)
!132 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Left", scope: !2, file: !3, line: 58, size: 256, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !133, vtableHolder: !132, identifier: "_ZTSN4shop4LeftE")
!133 = !{!134, !135, !136}
!134 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !132, baseType: !9, offset: 24, flags: DIFlagVirtual, extraData: i32 0)
!135 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Left", scope: !3, file: !3, baseType: !12, size: 64, flags: DIFlagArtificial)
!136 = !DIDerivedType(tag: DW_TAG_member, name: "left", scope: !132, file: !3, line: 59, baseType: !4, size: 32, offset: 64)
!137 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !129, baseType: !138, offset: 128, extraData: i32 0)
!138 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Right", scope: !2, file: !3, line: 61, size: 256, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !139, vtableHolder: !138, identifier: "_ZTSN4shop5RightE")
!139 = !{!140, !141, !142}
!140 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !138, baseType: !9, offset: 24, flags: DIFlagVirtual, extraData: i32 0)
!141 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Right", scope: !3, file: !3, baseType: !12, size: 64, flags: DIFlagArtificial)
!142 = !DIDerivedType(tag: DW_TAG_member, name: "right", scope: !138, file: !3, line: 62, baseType: !33, size: 8, offset: 64)
!143 = !DIDerivedType(tag: DW_TAG_member, name: "both", scope: !129, file: !3, line: 66, baseType: !144, size: 64, offset: 256)
!144 = !DIBasicType(name: "double", size: 64, encoding: DW_ATE_float)
!145 = !DISubprogram(name: "price", linkageName: "_ZNK4shop4Both5priceEv", scope: !129, file: !3, line: 65, type: !146, scopeLine: 65, containingType: !129, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual | DISPFlagOptimized)
!146 = !DISubroutineType(types: !147)
!147 = !{!4, !148}
!148 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !149, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!149 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !129)
!150 = !DIGlobalVariableExpression(var: !151, expr: !DIExpression())
!151 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTVN4shop4ItemE", scope: !121, file: !3, type: !127, isLocal: false, isDefinition: true, declaration: !152, align: 64)
!152 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !9, file: !3, baseType: !127, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!153 = !DIGlobalVariableExpression(var: !154, expr: !DIExpression())
!154 = distinct !DIGlobalVariable(scope: null, file: !3, line: 45, type: !155, isLocal: true, isDefinition: true)
!155 = !DICompositeType(tag: DW_TAG_array_type, baseType: !68, size: 40, elements: !156)
!156 = !{!157}
!157 = !DISubrange(count: 5)
!158 = !DIGlobalVariableExpression(var: !159, expr: !DIExpression())
!159 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTVN4shop4BookE", scope: !121, file: !3, type: !127, isLocal: false, isDefinition: true, declaration: !160, align: 64)
!160 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !6, file: !3, baseType: !127, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!161 = !DIGlobalVariableExpression(var: !162, expr: !DIExpression(DW_OP_constu, 1, DW_OP_stack_value))
!162 = distinct !DIGlobalVariable(name: "lowest", scope: !2, file: !3, line: 84, type: !163, isLocal: true, isDefinition: true)
!163 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !43)
!164 = !{i32 7, !"Dwarf Version", i32 5}
!165 = !{i32 2, !"Debug Info Version", i32 3}
!166 = !{i32 1, !"long-double-type", !"x86_fp80"}
!167 = !{i32 2, !"debugger-tuning", !"gdb"}
!168 = !{i32 8, !"PIC Level", i32 2}
!169 = !{i32 7, !"PIE Level", i32 2}
!170 = !{i32 7, !"uwtable", i32 2}
!171 = !{i32 7, !"debug-info-assignment-tracking", i1 true}
!172 = !{!"clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)"}
!173 = !{!174, !175, i64 0}
!174 = !{!"__libc_errno", !175, i64 0}
!175 = !{!"int", !176, i64 0}
!176 = !{!"omnipotent char", !177, i64 0}
!177 = !{!"Simple C++ TBAA"}
!178 = distinct !DISubprogram(name: "shop", linkageName: "_ZN4shop4shopERNS_6HolderEPNS_4BookE", scope: !2, file: !3, line: 99, type: !179, scopeLine: 99, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !121, retainedNodes: !206, keyInstructions: true)
!179 = !DISubroutineType(types: !180)
!180 = !{!4, !181, !192}
!181 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !182, size: 64)
!182 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Holder", scope: !2, file: !3, line: 76, size: 512, flags: DIFlagTypePassByValue, elements: !183, identifier: "_ZTSN4shop6HolderE")
!183 = !{!184, !187, !201, !202}
!184 = !DIDerivedType(tag: DW_TAG_member, name: "later", scope: !182, file: !3, line: 77, baseType: !185, size: 64)
!185 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !186, size: 64)
!186 = !DICompositeType(tag: DW_TAG_structure_type, name: "Later", scope: !2, file: !3, line: 75, flags: DIFlagFwdDecl | DIFlagNonTrivial, identifier: "_ZTSN4shop5LaterE")
!187 = !DIDerivedType(tag: DW_TAG_member, name: "shelf", scope: !182, file: !3, line: 78, baseType: !188, size: 384, offset: 64)
!188 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Shelf<shop::Book *, 4>", scope: !2, file: !3, line: 69, size: 384, flags: DIFlagTypePassByValue, elements: !189, templateParams: !198, identifier: "_ZTSN4shop5ShelfIPNS_4BookELi4EEE")
!189 = !{!190, !195, !197}
!190 = !DIDerivedType(tag: DW_TAG_member, name: "items", scope: !188, file: !3, line: 70, baseType: !191, size: 256)
!191 = !DICompositeType(tag: DW_TAG_array_type, baseType: !192, size: 256, elements: !193)
!192 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)
!193 = !{!194}
!194 = !DISubrange(count: 4)
!195 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !188, file: !3, line: 71, baseType: !196, size: 64, offset: 256)
!196 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !188, size: 64)
!197 = !DIDerivedType(tag: DW_TAG_member, name: "used", scope: !188, file: !3, line: 72, baseType: !44, size: 8, offset: 320)
!198 = !{!199, !200}
!199 = !DITemplateTypeParameter(name: "T", type: !192)
!200 = !DITemplateValueParameter(name: "N", type: !4, value: i32 4)
!201 = !DIDerivedType(tag: DW_TAG_member, name: "length", scope: !182, file: !3, line: 79, baseType: !4, size: 32, offset: 448)
!202 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !182, file: !3, line: 80, baseType: !203, offset: 480)
!203 = !DICompositeType(tag: DW_TAG_array_type, baseType: !33, elements: !204)
!204 = !{!205}
!205 = !DISubrange(count: -1)
!206 = !{!207, !208, !209, !210, !217}
!207 = !DILocalVariable(name: "h", arg: 1, scope: !178, file: !3, line: 99, type: !181)
!208 = !DILocalVariable(name: "b", arg: 2, scope: !178, file: !3, line: 99, type: !192)
!209 = !DILocalVariable(name: "both", scope: !178, file: !3, line: 100, type: !129)
!210 = !DILocalVariable(name: "hidden", scope: !178, file: !3, line: 103, type: !211)
!211 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Hidden", scope: !212, file: !3, line: 88, size: 128, flags: DIFlagTypePassByValue, elements: !213)
!212 = !DINamespace(scope: !2)
!213 = !{!214, !216}
!214 = !DIDerivedType(tag: DW_TAG_member, name: "value", scope: !211, file: !3, line: 89, baseType: !215, size: 64)
!215 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!216 = !DIDerivedType(tag: DW_TAG_member, name: "mark", scope: !211, file: !3, line: 90, baseType: !33, size: 8, offset: 64)
!217 = !DILocalVariable(name: "book", scope: !178, file: !3, line: 104, type: !6)
!218 = distinct !DIAssignID()
!219 = !DILocation(line: 0, scope: !178)
!220 = !DILocalVariable(name: "hidden", arg: 3, scope: !221, file: !3, line: 94, type: !227)
!221 = distinct !DISubprogram(name: "look", linkageName: "_ZN4shop4lookERKNS_6HolderEPNS_4BothEPNS_12_GLOBAL__N_16HiddenEONS_4BookE", scope: !2, file: !3, line: 94, type: !222, scopeLine: 94, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !121, retainedNodes: !229, keyInstructions: true)
!222 = !DISubroutineType(types: !223)
!223 = !{!4, !224, !226, !227, !228}
!224 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !225, size: 64)
!225 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !182)
!226 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !129, size: 64)
!227 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !211, size: 64)
!228 = !DIDerivedType(tag: DW_TAG_rvalue_reference_type, baseType: !6, size: 64)
!229 = !{!230, !231, !220, !232}
!230 = !DILocalVariable(name: "h", arg: 1, scope: !221, file: !3, line: 94, type: !224)
!231 = !DILocalVariable(name: "b", arg: 2, scope: !221, file: !3, line: 94, type: !226)
!232 = !DILocalVariable(name: "book", arg: 4, scope: !221, file: !3, line: 94, type: !228)
!233 = distinct !DILocation(line: 0, scope: !221, inlinedAt: !234)
!234 = distinct !DILocation(line: 106, column: 12, scope: !178)
!235 = distinct !DIAssignID()
!236 = distinct !DIAssignID()
!237 = distinct !DIAssignID()
!238 = distinct !DIAssignID()
!239 = distinct !DIAssignID()
!240 = distinct !DIAssignID()
!241 = distinct !DIAssignID()
!242 = distinct !DIAssignID()
!243 = distinct !DIAssignID()
!244 = distinct !DIAssignID()
!245 = !DILocation(line: 105, column: 26, scope: !178)
!246 = !DILocation(line: 105, column: 26, scope: !178, atomGroup: 5, atomRank: 2)
!247 = !{!248, !175, i64 8}
!248 = !{!"_ZTSN4shop4ItemE", !175, i64 8}
!249 = !DILocation(line: 95, column: 20, scope: !221, inlinedAt: !234)
!250 = !{!251, !176, i64 40}
!251 = !{!"_ZTSN4shop5ShelfIPNS_4BookELi4EEE", !176, i64 0, !252, i64 32, !176, i64 40}
!252 = !{!"p1 _ZTSN4shop5ShelfIPNS_4BookELi4EEE", !253, i64 0}
!253 = !{!"any pointer", !176, i64 0}
!254 = !DILocation(line: 95, column: 12, scope: !221, inlinedAt: !234)
!255 = !DILocation(line: 106, column: 72, scope: !178)
!256 = !{!257, !176, i64 16}
!257 = !{!"_ZTSN4shop5ShelfIsLi3EEE", !176, i64 0, !258, i64 8, !176, i64 16}
!258 = !{!"p1 _ZTSN4shop5ShelfIsLi3EEE", !253, i64 0}
!259 = !DILocation(line: 106, column: 66, scope: !178)
!260 = !DILocation(line: 95, column: 69, scope: !221, inlinedAt: !234)
!261 = !DILocation(line: 95, column: 87, scope: !221, inlinedAt: !234, atomGroup: 1, atomRank: 2)
!262 = !DILocation(line: 106, column: 64, scope: !178, atomGroup: 7, atomRank: 2)
!263 = !DILocation(line: 107, column: 1, scope: !178, atomGroup: 7, atomRank: 1)
