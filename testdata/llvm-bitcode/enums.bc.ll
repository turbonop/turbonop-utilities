; ModuleID = 'enums.bc'
source_filename = "enums.a10bd88623aff814-cgu.0"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-musl"

@_RNvCsdPfdOKFkGpI_5enums5LIMIT = local_unnamed_addr constant [4 x i8] c"\01\00\0C\00", align 2, !dbg !0, !guid !22

; Function Attrs: nounwind nonlazybind uwtable
define noundef i32 @weigh(ptr noalias nofree noundef readonly align 8 captures(address, read_provenance) dereferenceable(96) %r, ptr noalias nofree noundef readonly align 4 captures(none) dereferenceable(8) %s) unnamed_addr #0 personality ptr @rust_eh_personality !dbg !39 !guid !199 {
start:
    #dbg_value(ptr %r, !175, !DIExpression(), !200)
    #dbg_value(ptr %s, !176, !DIExpression(), !200)
  %0 = getelementptr inbounds nuw i8, ptr %r, i64 56, !dbg !201
  %1 = load i8, ptr %0, align 8, !dbg !201, !range !202, !noundef !13
  switch i8 %1, label %default.unreachable [
    i8 -1, label %bb10
    i8 0, label %bb10
    i8 1, label %bb6
    i8 2, label %bb5
    i8 3, label %bb4
  ], !dbg !203

default.unreachable:                              ; preds = %start
  unreachable

bb6:                                              ; preds = %start
    #dbg_value(ptr %r, !179, !DIExpression(DW_OP_plus_uconst, 60, DW_OP_stack_value), !204)
  %2 = getelementptr inbounds nuw i8, ptr %r, i64 60, !dbg !205
  %_7 = load i32, ptr %2, align 4, !dbg !205, !noundef !13
    #dbg_value(i32 %_7, !177, !DIExpression(), !206)
  br label %bb10, !dbg !207

bb5:                                              ; preds = %start
    #dbg_value(ptr %r, !182, !DIExpression(DW_OP_plus_uconst, 64, DW_OP_stack_value), !208)
  %3 = getelementptr inbounds nuw i8, ptr %r, i64 72, !dbg !209
  %_30.1 = load i64, ptr %3, align 8, !dbg !209, !noundef !13
  %4 = trunc i64 %_30.1 to i32, !dbg !209
    #dbg_value(i32 %4, !177, !DIExpression(), !206)
  br label %bb10, !dbg !210

bb4:                                              ; preds = %start
    #dbg_value(ptr %r, !185, !DIExpression(DW_OP_plus_uconst, 57, DW_OP_stack_value), !211)
    #dbg_value(ptr %r, !188, !DIExpression(DW_OP_plus_uconst, 60, DW_OP_stack_value), !212)
  %5 = getelementptr inbounds nuw i8, ptr %r, i64 57, !dbg !213
  %_13 = load i8, ptr %5, align 1, !dbg !213, !noundef !13
    #dbg_value(i8 %_13, !214, !DIExpression(), !223)
  %_0.i1 = zext i8 %_13 to i32, !dbg !225
  %6 = getelementptr inbounds nuw i8, ptr %r, i64 60, !dbg !226
  %_15 = load i16, ptr %6, align 4, !dbg !226, !noundef !13
    #dbg_value(i16 %_15, !227, !DIExpression(), !233)
  %_0.i2 = zext i16 %_15 to i32, !dbg !235
  %7 = add nuw nsw i32 %_0.i2, %_0.i1, !dbg !236
    #dbg_value(i32 %7, !177, !DIExpression(), !206)
  br label %bb10, !dbg !237

bb10:                                             ; preds = %bb4, %bb5, %bb6, %start, %start
  %nested.sroa.0.0 = phi i32 [ %7, %bb4 ], [ %_7, %bb6 ], [ %4, %bb5 ], [ 0, %start ], [ 0, %start ], !dbg !200
    #dbg_value(i32 %nested.sroa.0.0, !177, !DIExpression(), !206)
  %_17 = load i8, ptr %s, align 4, !dbg !238, !range !239, !noundef !13
  %8 = icmp eq i8 %_17, -1, !dbg !240
  %9 = getelementptr inbounds nuw i8, ptr %s, i64 1, !dbg !240
  %_19 = load i8, ptr %9, align 1, !dbg !240
  %_0.i = zext i8 %_19 to i32, !dbg !240
  %10 = getelementptr inbounds nuw i8, ptr %s, i64 4, !dbg !240
  %11 = load i32, ptr %10, align 4, !dbg !240
  %signed.sroa.0.0 = select i1 %8, i32 %_0.i, i32 %11, !dbg !240
    #dbg_value(i32 %signed.sroa.0.0, !190, !DIExpression(), !241)
    #dbg_value(i32 12, !197, !DIExpression(), !242)
  %12 = getelementptr inbounds nuw i8, ptr %r, i64 48, !dbg !243
  %_26 = load ptr, ptr %12, align 8, !dbg !243, !nonnull !13, !noundef !13
  %_27 = getelementptr inbounds nuw i8, ptr %r, i64 84, !dbg !244
  %_25 = tail call noundef i32 %_26(ptr noalias nofree noundef readonly align 2 captures(address, read_provenance) dereferenceable(2) %_27) #2, !dbg !243
  %13 = getelementptr inbounds nuw i8, ptr %r, i64 80, !dbg !245
  %_29 = load i32, ptr %13, align 8, !dbg !245, !noundef !13
  %_24 = add i32 %nested.sroa.0.0, 12, !dbg !243
  %_23 = add i32 %_24, %signed.sroa.0.0, !dbg !243
  %_22 = add i32 %_23, %_25, !dbg !243
  %_0 = add i32 %_22, %_29, !dbg !243
  ret i32 %_0, !dbg !246
}

; Function Attrs: nonlazybind
declare i32 @rust_eh_personality(...) unnamed_addr #1

attributes #0 = { nounwind nonlazybind uwtable "probe-stack"="inline-asm" "target-cpu"="x86-64" }
attributes #1 = { nonlazybind "target-cpu"="x86-64" }
attributes #2 = { nounwind }

!llvm.module.flags = !{!23, !24, !25, !26, !27}
!llvm.ident = !{!28}
!llvm.dbg.cu = !{!29}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "LIMIT", linkageName: "_RNvCsdPfdOKFkGpI_5enums5LIMIT", scope: !2, file: !3, line: 41, type: !4, isLocal: false, isDefinition: true, align: 16)
!2 = !DINamespace(name: "enums", scope: null)
!3 = !DIFile(filename: "R:\\tools\\llvm-bitcode\\enums.rs", directory: "", checksumkind: CSK_MD5, checksum: "af24a7cd11e668659225ae251b527e5e")
!4 = !DICompositeType(tag: DW_TAG_structure_type, name: "Option<u16>", scope: !6, file: !5, size: 32, align: 16, flags: DIFlagPublic, elements: !8, templateParams: !13, identifier: "f0c4d69982b21d0fd2d65254129f91da")
!5 = !DIFile(filename: "<unknown>", directory: "")
!6 = !DINamespace(name: "option", scope: !7)
!7 = !DINamespace(name: "core", scope: null)
!8 = !{!9}
!9 = !DICompositeType(tag: DW_TAG_variant_part, scope: !4, file: !5, size: 32, align: 16, elements: !10, templateParams: !13, identifier: "df562e4bc0c3e827d41e63df8ec465e8", discriminator: !21)
!10 = !{!11, !17}
!11 = !DIDerivedType(tag: DW_TAG_member, name: "None", scope: !9, file: !5, baseType: !12, size: 32, align: 16, extraData: i16 0)
!12 = !DICompositeType(tag: DW_TAG_structure_type, name: "None", scope: !4, file: !5, size: 32, align: 16, flags: DIFlagPublic, elements: !13, templateParams: !14, identifier: "a509a9bc8f327abba9d683a104729a2b")
!13 = !{}
!14 = !{!15}
!15 = !DITemplateTypeParameter(name: "T", type: !16)
!16 = !DIBasicType(name: "u16", size: 16, encoding: DW_ATE_unsigned)
!17 = !DIDerivedType(tag: DW_TAG_member, name: "Some", scope: !9, file: !5, baseType: !18, size: 32, align: 16, extraData: i16 1)
!18 = !DICompositeType(tag: DW_TAG_structure_type, name: "Some", scope: !4, file: !5, size: 32, align: 16, flags: DIFlagPublic, elements: !19, templateParams: !14, identifier: "b9d01e61377c7d97f7a2682efbe7f8ba")
!19 = !{!20}
!20 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !18, file: !5, baseType: !16, size: 16, align: 16, offset: 16, flags: DIFlagPublic)
!21 = !DIDerivedType(tag: DW_TAG_member, scope: !4, file: !5, baseType: !16, size: 16, align: 16, flags: DIFlagArtificial)
!22 = !{i64 -8442479733539999805}
!23 = !{i32 8, !"PIC Level", i32 2}
!24 = !{i32 2, !"RtLibUseGOT", i32 1}
!25 = !{i32 7, !"uwtable", i32 2}
!26 = !{i32 7, !"Dwarf Version", i32 4}
!27 = !{i32 2, !"Debug Info Version", i32 3}
!28 = !{!"rustc version 1.100.0 (0ef1bc386 2026-11-09)"}
!29 = distinct !DICompileUnit(language: DW_LANG_Rust, file: !30, producer: "clang LLVM (rustc version 1.100.0 (0ef1bc386 2026-11-09))", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, enums: !31, globals: !38, splitDebugInlining: false, nameTableKind: None)
!30 = !DIFile(filename: "R:\\tools\\llvm-bitcode\\enums.rs\\@\\enums.a10bd88623aff814-cgu.0", directory: "R:\\target\\fixtures\\llvm-bitcode")
!31 = !{!32}
!32 = !DICompositeType(tag: DW_TAG_enumeration_type, name: "Plain", scope: !2, file: !5, baseType: !33, size: 8, align: 8, flags: DIFlagEnumClass, elements: !34)
!33 = !DIBasicType(name: "u8", size: 8, encoding: DW_ATE_unsigned)
!34 = !{!35, !36, !37}
!35 = !DIEnumerator(name: "One", value: 0, isUnsigned: true)
!36 = !DIEnumerator(name: "Two", value: 5, isUnsigned: true)
!37 = !DIEnumerator(name: "Three", value: 200, isUnsigned: true)
!38 = !{!0}
!39 = distinct !DISubprogram(name: "weigh", scope: !2, file: !3, line: 44, type: !40, scopeLine: 44, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !29, templateParams: !13, retainedNodes: !174)
!40 = !DISubroutineType(types: !41)
!41 = !{!42, !43, !159}
!42 = !DIBasicType(name: "u32", size: 32, encoding: DW_ATE_unsigned)
!43 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&enums::Record<i16>", baseType: !44, size: 64, align: 64, dwarfAddressSpace: 0)
!44 = !DICompositeType(tag: DW_TAG_structure_type, name: "Record<i16>", scope: !2, file: !5, size: 768, align: 64, flags: DIFlagPublic, elements: !45, templateParams: !157, identifier: "e1c0051049bb309ec5e1e9f00dc27e1b")
!45 = !{!46, !48, !73, !94, !96, !101, !105, !111, !116, !154, !155}
!46 = !DIDerivedType(tag: DW_TAG_member, name: "flag", scope: !44, file: !5, baseType: !47, size: 8, align: 8, offset: 744, flags: DIFlagPublic)
!47 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!48 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !44, file: !5, baseType: !49, size: 32, align: 32, offset: 640, flags: DIFlagPublic)
!49 = !DICompositeType(tag: DW_TAG_structure_type, name: "Option<core::num::nonzero::NonZero<u32>>", scope: !6, file: !5, size: 32, align: 32, flags: DIFlagPublic, elements: !50, templateParams: !13, identifier: "2d730ccdcf18664365acd66388b1f761")
!50 = !{!51}
!51 = !DICompositeType(tag: DW_TAG_variant_part, scope: !49, file: !5, size: 32, align: 32, elements: !52, templateParams: !13, identifier: "baed8e2d82cc9f3b64a79dec18fd02ae", discriminator: !72)
!52 = !{!53, !68}
!53 = !DIDerivedType(tag: DW_TAG_member, name: "None", scope: !51, file: !5, baseType: !54, size: 32, align: 32, extraData: i32 0)
!54 = !DICompositeType(tag: DW_TAG_structure_type, name: "None", scope: !49, file: !5, size: 32, align: 32, flags: DIFlagPublic, elements: !13, templateParams: !55, identifier: "36fe3fd4ac34c27fb92f6b0a18bb571d")
!55 = !{!56}
!56 = !DITemplateTypeParameter(name: "T", type: !57)
!57 = !DICompositeType(tag: DW_TAG_structure_type, name: "NonZero<u32>", scope: !58, file: !5, size: 32, align: 32, flags: DIFlagPublic, elements: !60, templateParams: !66, identifier: "b5abb8054818af6e23549db665ec6dcb")
!58 = !DINamespace(name: "nonzero", scope: !59)
!59 = !DINamespace(name: "num", scope: !7)
!60 = !{!61}
!61 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !57, file: !5, baseType: !62, size: 32, align: 32, flags: DIFlagPrivate)
!62 = !DICompositeType(tag: DW_TAG_structure_type, name: "NonZeroU32Inner", scope: !63, file: !5, size: 32, align: 32, flags: DIFlagPublic, elements: !64, templateParams: !13, identifier: "9f9436290cb742c3227d74c17e67dee5")
!63 = !DINamespace(name: "niche_types", scope: !59)
!64 = !{!65}
!65 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !62, file: !5, baseType: !42, size: 32, align: 32, flags: DIFlagPrivate)
!66 = !{!67}
!67 = !DITemplateTypeParameter(name: "T", type: !42)
!68 = !DIDerivedType(tag: DW_TAG_member, name: "Some", scope: !51, file: !5, baseType: !69, size: 32, align: 32)
!69 = !DICompositeType(tag: DW_TAG_structure_type, name: "Some", scope: !49, file: !5, size: 32, align: 32, flags: DIFlagPublic, elements: !70, templateParams: !55, identifier: "ee524ac7e0ae6d6a8249a13df97b68e7")
!70 = !{!71}
!71 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !69, file: !5, baseType: !57, size: 32, align: 32, flags: DIFlagPublic)
!72 = !DIDerivedType(tag: DW_TAG_member, scope: !49, file: !5, baseType: !42, size: 32, align: 32, flags: DIFlagArtificial)
!73 = !DIDerivedType(tag: DW_TAG_member, name: "text", scope: !44, file: !5, baseType: !74, size: 128, align: 64, flags: DIFlagPublic)
!74 = !DICompositeType(tag: DW_TAG_structure_type, name: "Option<&str>", scope: !6, file: !5, size: 128, align: 64, flags: DIFlagPublic, elements: !75, templateParams: !13, identifier: "7212b19486fde5b8712eea454094039")
!75 = !{!76}
!76 = !DICompositeType(tag: DW_TAG_variant_part, scope: !74, file: !5, size: 128, align: 64, elements: !77, templateParams: !13, identifier: "cb2ed40743337f65f29842d2e06f117", discriminator: !92)
!77 = !{!78, !88}
!78 = !DIDerivedType(tag: DW_TAG_member, name: "None", scope: !76, file: !5, baseType: !79, size: 128, align: 64, extraData: i64 0)
!79 = !DICompositeType(tag: DW_TAG_structure_type, name: "None", scope: !74, file: !5, size: 128, align: 64, flags: DIFlagPublic, elements: !13, templateParams: !80, identifier: "cc8f68e1d20a101869c24b6b0b74750")
!80 = !{!81}
!81 = !DITemplateTypeParameter(name: "T", type: !82)
!82 = !DICompositeType(tag: DW_TAG_structure_type, name: "&str", file: !5, size: 128, align: 64, elements: !83, templateParams: !13, identifier: "6fc9dd7daffb1f73292744aea0793200")
!83 = !{!84, !86}
!84 = !DIDerivedType(tag: DW_TAG_member, name: "data_ptr", scope: !82, file: !5, baseType: !85, size: 64, align: 64)
!85 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64, align: 64, dwarfAddressSpace: 0)
!86 = !DIDerivedType(tag: DW_TAG_member, name: "length", scope: !82, file: !5, baseType: !87, size: 64, align: 64, offset: 64)
!87 = !DIBasicType(name: "usize", size: 64, encoding: DW_ATE_unsigned)
!88 = !DIDerivedType(tag: DW_TAG_member, name: "Some", scope: !76, file: !5, baseType: !89, size: 128, align: 64)
!89 = !DICompositeType(tag: DW_TAG_structure_type, name: "Some", scope: !74, file: !5, size: 128, align: 64, flags: DIFlagPublic, elements: !90, templateParams: !80, identifier: "bf3da695e1805ef02593334ab68422c0")
!90 = !{!91}
!91 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !89, file: !5, baseType: !82, size: 128, align: 64, flags: DIFlagPublic)
!92 = !DIDerivedType(tag: DW_TAG_member, scope: !74, file: !5, baseType: !93, size: 64, align: 64, flags: DIFlagArtificial)
!93 = !DIBasicType(name: "u64", size: 64, encoding: DW_ATE_unsigned)
!94 = !DIDerivedType(tag: DW_TAG_member, name: "value", scope: !44, file: !5, baseType: !95, size: 16, align: 16, offset: 672, flags: DIFlagPublic)
!95 = !DIBasicType(name: "i16", size: 16, encoding: DW_ATE_signed)
!96 = !DIDerivedType(tag: DW_TAG_member, name: "pair", scope: !44, file: !5, baseType: !97, size: 128, align: 64, offset: 128, flags: DIFlagPublic)
!97 = !DICompositeType(tag: DW_TAG_structure_type, name: "(u8, u64)", file: !5, size: 128, align: 64, elements: !98, templateParams: !13, identifier: "2007716796a0784490747381d4cffb")
!98 = !{!99, !100}
!99 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !97, file: !5, baseType: !33, size: 8, align: 8)
!100 = !DIDerivedType(tag: DW_TAG_member, name: "__1", scope: !97, file: !5, baseType: !93, size: 64, align: 64, offset: 64)
!101 = !DIDerivedType(tag: DW_TAG_member, name: "list", scope: !44, file: !5, baseType: !102, size: 48, align: 16, offset: 688, flags: DIFlagPublic)
!102 = !DICompositeType(tag: DW_TAG_array_type, baseType: !16, size: 48, align: 16, elements: !103)
!103 = !{!104}
!104 = !DISubrange(count: 3, lowerBound: 0)
!105 = !DIDerivedType(tag: DW_TAG_member, name: "rest", scope: !44, file: !5, baseType: !106, size: 128, align: 64, offset: 256, flags: DIFlagPublic)
!106 = !DICompositeType(tag: DW_TAG_structure_type, name: "&[i16]", file: !5, size: 128, align: 64, elements: !107, templateParams: !13, identifier: "76abe24b2fb6a51428068a0b6f3e721")
!107 = !{!108, !110}
!108 = !DIDerivedType(tag: DW_TAG_member, name: "data_ptr", scope: !106, file: !5, baseType: !109, size: 64, align: 64)
!109 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !95, size: 64, align: 64, dwarfAddressSpace: 0)
!110 = !DIDerivedType(tag: DW_TAG_member, name: "length", scope: !106, file: !5, baseType: !87, size: 64, align: 64, offset: 64)
!111 = !DIDerivedType(tag: DW_TAG_member, name: "visit", scope: !44, file: !5, baseType: !112, size: 64, align: 64, offset: 384, flags: DIFlagPublic)
!112 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "fn(&i16) -> u32", baseType: !113, size: 64, align: 64, dwarfAddressSpace: 0)
!113 = !DISubroutineType(types: !114)
!114 = !{!42, !115}
!115 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&i16", baseType: !95, size: 64, align: 64, dwarfAddressSpace: 0)
!116 = !DIDerivedType(tag: DW_TAG_member, name: "nested", scope: !44, file: !5, baseType: !117, size: 192, align: 64, offset: 448, flags: DIFlagPublic)
!117 = !DICompositeType(tag: DW_TAG_structure_type, name: "Option<enums::Message>", scope: !6, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !118, templateParams: !13, identifier: "601e85557fc20695d2e953cd3f879f7a")
!118 = !{!119}
!119 = !DICompositeType(tag: DW_TAG_variant_part, scope: !117, file: !5, size: 192, align: 64, elements: !120, templateParams: !13, identifier: "a04a1dad568e13df3d55f79d552a5ca4", discriminator: !153)
!120 = !{!121, !149}
!121 = !DIDerivedType(tag: DW_TAG_member, name: "None", scope: !119, file: !5, baseType: !122, size: 192, align: 64, extraData: i8 -1)
!122 = !DICompositeType(tag: DW_TAG_structure_type, name: "None", scope: !117, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !13, templateParams: !123, identifier: "feeec034026c4e54cc459dc60fd70dc0")
!123 = !{!124}
!124 = !DITemplateTypeParameter(name: "T", type: !125)
!125 = !DICompositeType(tag: DW_TAG_structure_type, name: "Message", scope: !2, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !126, templateParams: !13, identifier: "f591f46bd07c7f47cb4b808df798fc56")
!126 = !{!127}
!127 = !DICompositeType(tag: DW_TAG_variant_part, scope: !125, file: !5, size: 192, align: 64, elements: !128, templateParams: !13, identifier: "f7957adbc2365bb7778956d434f2aef", discriminator: !148)
!128 = !{!129, !131, !138, !142}
!129 = !DIDerivedType(tag: DW_TAG_member, name: "Quit", scope: !127, file: !5, baseType: !130, size: 192, align: 64, extraData: i8 0)
!130 = !DICompositeType(tag: DW_TAG_structure_type, name: "Quit", scope: !125, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !13, identifier: "cc3f77ac9da18edcb7419c3b9cfb200")
!131 = !DIDerivedType(tag: DW_TAG_member, name: "Move", scope: !127, file: !5, baseType: !132, size: 192, align: 64, extraData: i8 1)
!132 = !DICompositeType(tag: DW_TAG_structure_type, name: "Move", scope: !125, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !133, templateParams: !13, identifier: "8388b8f3f1ba1db7543a4c05c0c0ec6c")
!133 = !{!134, !136}
!134 = !DIDerivedType(tag: DW_TAG_member, name: "x", scope: !132, file: !5, baseType: !135, size: 32, align: 32, offset: 32, flags: DIFlagPublic)
!135 = !DIBasicType(name: "i32", size: 32, encoding: DW_ATE_signed)
!136 = !DIDerivedType(tag: DW_TAG_member, name: "y", scope: !132, file: !5, baseType: !137, size: 64, align: 64, offset: 64, flags: DIFlagPublic)
!137 = !DIBasicType(name: "i64", size: 64, encoding: DW_ATE_signed)
!138 = !DIDerivedType(tag: DW_TAG_member, name: "Write", scope: !127, file: !5, baseType: !139, size: 192, align: 64, extraData: i8 2)
!139 = !DICompositeType(tag: DW_TAG_structure_type, name: "Write", scope: !125, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !140, templateParams: !13, identifier: "448b481a4516d4fe1abf8ea638ccac02")
!140 = !{!141}
!141 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !139, file: !5, baseType: !82, size: 128, align: 64, offset: 64, flags: DIFlagPublic)
!142 = !DIDerivedType(tag: DW_TAG_member, name: "Color", scope: !127, file: !5, baseType: !143, size: 192, align: 64, extraData: i8 3)
!143 = !DICompositeType(tag: DW_TAG_structure_type, name: "Color", scope: !125, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !144, templateParams: !13, identifier: "113abd105165ba01369dcd0a7be06b2f")
!144 = !{!145, !146, !147}
!145 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !143, file: !5, baseType: !33, size: 8, align: 8, offset: 8, flags: DIFlagPublic)
!146 = !DIDerivedType(tag: DW_TAG_member, name: "__1", scope: !143, file: !5, baseType: !16, size: 16, align: 16, offset: 32, flags: DIFlagPublic)
!147 = !DIDerivedType(tag: DW_TAG_member, name: "__2", scope: !143, file: !5, baseType: !33, size: 8, align: 8, offset: 16, flags: DIFlagPublic)
!148 = !DIDerivedType(tag: DW_TAG_member, scope: !125, file: !5, baseType: !33, size: 8, align: 8, flags: DIFlagArtificial)
!149 = !DIDerivedType(tag: DW_TAG_member, name: "Some", scope: !119, file: !5, baseType: !150, size: 192, align: 64)
!150 = !DICompositeType(tag: DW_TAG_structure_type, name: "Some", scope: !117, file: !5, size: 192, align: 64, flags: DIFlagPublic, elements: !151, templateParams: !123, identifier: "112e652deab2e099c8b7a9defc83eb2")
!151 = !{!152}
!152 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !150, file: !5, baseType: !125, size: 192, align: 64, flags: DIFlagPublic)
!153 = !DIDerivedType(tag: DW_TAG_member, scope: !117, file: !5, baseType: !33, size: 8, align: 8, flags: DIFlagArtificial)
!154 = !DIDerivedType(tag: DW_TAG_member, name: "plain", scope: !44, file: !5, baseType: !32, size: 8, align: 8, offset: 736, flags: DIFlagPublic)
!155 = !DIDerivedType(tag: DW_TAG_member, name: "unit", scope: !44, file: !5, baseType: !156, align: 8, offset: 736, flags: DIFlagPublic)
!156 = !DIBasicType(name: "()", encoding: DW_ATE_unsigned)
!157 = !{!158}
!158 = !DITemplateTypeParameter(name: "T", type: !95)
!159 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&enums::Signed", baseType: !160, size: 64, align: 64, dwarfAddressSpace: 0)
!160 = !DICompositeType(tag: DW_TAG_structure_type, name: "Signed", scope: !2, file: !5, size: 64, align: 32, flags: DIFlagPublic, elements: !161, templateParams: !13, identifier: "73b549c248281ee675b33c81909f0fa3")
!161 = !{!162}
!162 = !DICompositeType(tag: DW_TAG_variant_part, scope: !160, file: !5, size: 64, align: 32, elements: !163, templateParams: !13, identifier: "a11c70eec68c89f27659c7dc0ee6b88e", discriminator: !172)
!163 = !{!164, !168}
!164 = !DIDerivedType(tag: DW_TAG_member, name: "Less", scope: !162, file: !5, baseType: !165, size: 64, align: 32, extraData: i8 -1)
!165 = !DICompositeType(tag: DW_TAG_structure_type, name: "Less", scope: !160, file: !5, size: 64, align: 32, flags: DIFlagPublic, elements: !166, templateParams: !13, identifier: "edadcd7c97d8669e9b7f1274a0f85288")
!166 = !{!167}
!167 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !165, file: !5, baseType: !33, size: 8, align: 8, offset: 8, flags: DIFlagPublic)
!168 = !DIDerivedType(tag: DW_TAG_member, name: "More", scope: !162, file: !5, baseType: !169, size: 64, align: 32, extraData: i8 1)
!169 = !DICompositeType(tag: DW_TAG_structure_type, name: "More", scope: !160, file: !5, size: 64, align: 32, flags: DIFlagPublic, elements: !170, templateParams: !13, identifier: "53094e9d75053a8cad7572a04c432d85")
!170 = !{!171}
!171 = !DIDerivedType(tag: DW_TAG_member, name: "__0", scope: !169, file: !5, baseType: !42, size: 32, align: 32, offset: 32, flags: DIFlagPublic)
!172 = !DIDerivedType(tag: DW_TAG_member, scope: !160, file: !5, baseType: !173, size: 8, align: 8, flags: DIFlagArtificial)
!173 = !DIBasicType(name: "i8", size: 8, encoding: DW_ATE_signed)
!174 = !{!175, !176, !177, !179, !182, !185, !188, !190, !192, !194, !197}
!175 = !DILocalVariable(name: "r", arg: 1, scope: !39, file: !3, line: 44, type: !43)
!176 = !DILocalVariable(name: "s", arg: 2, scope: !39, file: !3, line: 44, type: !159)
!177 = !DILocalVariable(name: "nested", scope: !178, file: !3, line: 45, type: !42, align: 32)
!178 = distinct !DILexicalBlock(scope: !39, file: !3, line: 45, column: 5)
!179 = !DILocalVariable(name: "x", scope: !180, file: !3, line: 46, type: !181, align: 64)
!180 = distinct !DILexicalBlock(scope: !39, file: !3, line: 46, column: 9)
!181 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&i32", baseType: !135, size: 64, align: 64, dwarfAddressSpace: 0)
!182 = !DILocalVariable(name: "text", scope: !183, file: !3, line: 47, type: !184, align: 64)
!183 = distinct !DILexicalBlock(scope: !39, file: !3, line: 47, column: 9)
!184 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&&str", baseType: !82, size: 64, align: 64, dwarfAddressSpace: 0)
!185 = !DILocalVariable(name: "a", scope: !186, file: !3, line: 48, type: !187, align: 64)
!186 = distinct !DILexicalBlock(scope: !39, file: !3, line: 48, column: 9)
!187 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&u8", baseType: !33, size: 64, align: 64, dwarfAddressSpace: 0)
!188 = !DILocalVariable(name: "b", scope: !186, file: !3, line: 48, type: !189, align: 64)
!189 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&u16", baseType: !16, size: 64, align: 64, dwarfAddressSpace: 0)
!190 = !DILocalVariable(name: "signed", scope: !191, file: !3, line: 51, type: !42, align: 32)
!191 = distinct !DILexicalBlock(scope: !178, file: !3, line: 51, column: 5)
!192 = !DILocalVariable(name: "n", scope: !193, file: !3, line: 52, type: !187, align: 64)
!193 = distinct !DILexicalBlock(scope: !178, file: !3, line: 52, column: 9)
!194 = !DILocalVariable(name: "n", scope: !195, file: !3, line: 53, type: !196, align: 64)
!195 = distinct !DILexicalBlock(scope: !178, file: !3, line: 53, column: 9)
!196 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&u32", baseType: !42, size: 64, align: 64, dwarfAddressSpace: 0)
!197 = !DILocalVariable(name: "limit", scope: !198, file: !3, line: 55, type: !42, align: 32)
!198 = distinct !DILexicalBlock(scope: !191, file: !3, line: 55, column: 5)
!199 = !{i64 2719608372740106161}
!200 = !DILocation(line: 0, scope: !39)
!201 = !DILocation(line: 45, column: 24, scope: !39)
!202 = !{i8 -1, i8 4}
!203 = !DILocation(line: 45, column: 18, scope: !39)
!204 = !DILocation(line: 46, column: 30, scope: !180)
!205 = !DILocation(line: 46, column: 42, scope: !180)
!206 = !DILocation(line: 0, scope: !178)
!207 = !DILocation(line: 46, column: 50, scope: !39)
!208 = !DILocation(line: 47, column: 29, scope: !183)
!209 = !DILocation(line: 47, column: 39, scope: !183)
!210 = !DILocation(line: 47, column: 55, scope: !39)
!211 = !DILocation(line: 48, column: 29, scope: !186)
!212 = !DILocation(line: 48, column: 32, scope: !186)
!213 = !DILocation(line: 48, column: 52, scope: !186)
!214 = !DILocalVariable(name: "small", arg: 1, scope: !215, file: !216, line: 151, type: !33)
!215 = distinct !DISubprogram(name: "from", linkageName: "_RNvXs1d_NtNtCs1kUfppBMPy7_4core7convert3nummINtB8_4FromhE4from", scope: !217, file: !216, line: 151, type: !220, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !29, templateParams: !13, retainedNodes: !222)
!216 = !DIFile(filename: "/rust\\lib/rustlib/src/rust\\library/core/src/convert/num.rs", directory: "", checksumkind: CSK_MD5, checksum: "77db0bd882202963a7c7544a8310c141")
!217 = !DINamespace(name: "{impl#77}", scope: !218)
!218 = !DINamespace(name: "num", scope: !219)
!219 = !DINamespace(name: "convert", scope: !7)
!220 = !DISubroutineType(types: !221)
!221 = !{!42, !33}
!222 = !{!214}
!223 = !DILocation(line: 0, scope: !215, inlinedAt: !224)
!224 = distinct !DILocation(line: 48, column: 42, scope: !186)
!225 = !DILocation(line: 154, column: 17, scope: !215, inlinedAt: !224)
!226 = !DILocation(line: 48, column: 68, scope: !186)
!227 = !DILocalVariable(name: "small", arg: 1, scope: !228, file: !216, line: 151, type: !16)
!228 = distinct !DISubprogram(name: "from", linkageName: "_RNvXs1h_NtNtCs1kUfppBMPy7_4core7convert3nummINtB8_4FromtE4from", scope: !229, file: !216, line: 151, type: !230, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !29, templateParams: !13, retainedNodes: !232)
!229 = !DINamespace(name: "{impl#81}", scope: !218)
!230 = !DISubroutineType(types: !231)
!231 = !{!42, !16}
!232 = !{!227}
!233 = !DILocation(line: 0, scope: !228, inlinedAt: !234)
!234 = distinct !DILocation(line: 48, column: 58, scope: !186)
!235 = !DILocation(line: 154, column: 17, scope: !228, inlinedAt: !234)
!236 = !DILocation(line: 48, column: 42, scope: !186)
!237 = !DILocation(line: 48, column: 70, scope: !39)
!238 = !DILocation(line: 51, column: 24, scope: !178)
!239 = !{i8 -1, i8 2}
!240 = !DILocation(line: 51, column: 18, scope: !178)
!241 = !DILocation(line: 0, scope: !191)
!242 = !DILocation(line: 0, scope: !198)
!243 = !DILocation(line: 56, column: 5, scope: !198)
!244 = !DILocation(line: 56, column: 15, scope: !198)
!245 = !DILocation(line: 56, column: 53, scope: !198)
!246 = !DILocation(line: 57, column: 2, scope: !39)

^0 = module: (path: "enums.bc", hash: (2065369880, 4038481956, 911750345, 1272057198, 1033758891))
^1 = gv: (name: "weigh", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 39, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0), refs: (^3)))) ; guid = 2719608372740106161
^2 = gv: (name: "_RNvCsdPfdOKFkGpI_5enums5LIMIT", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 10004264340169551811
^3 = gv: (name: "rust_eh_personality") ; guid = 14807195490537628141
^4 = blockcount: 0
