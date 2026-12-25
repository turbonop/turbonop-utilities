; ModuleID = 'linked.bc'
source_filename = "llvm-link"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.Circle = type { %struct.Shape, double }
%struct.Shape = type { ptr }
%struct.__va_list_tag = type { i32, i32, ptr, ptr }
%struct.Failure = type { i32 }

$_ZN6CircleC2Ed = comdat any

$_ZN6CircleD2Ev = comdat any

$_ZN5ShapeD2Ev = comdat any

$_ZN5ShapeC2Ev = comdat any

$_ZN6CircleD0Ev = comdat any

$_ZNK6Circle4areaEv = comdat any

$_ZNK5Shape4nameEv = comdat any

$_ZN5ShapeD0Ev = comdat any

$_ZN6SquareC2Ed = comdat any

$_ZNK6Square4areaEv = comdat any

$_ZN6SquareD2Ev = comdat any

$_ZN6SquareD0Ev = comdat any

$_ZNK6Square4nameEv = comdat any

$_Z8clamp_toIiET_S0_S0_S0_ = comdat any

$_Z8clamp_toIlET_S0_S0_S0_ = comdat any

$_ZTI7Failure = comdat any

$_ZTS7Failure = comdat any

$_ZTV6Square = comdat any

$_ZTI6Square = comdat any

$_ZTS6Square = comdat any

$_ZTI5Shape = comdat any

$_ZTS5Shape = comdat any

$_ZTV5Shape = comdat any

$_ZTV6Circle = comdat any

$_ZTI6Circle = comdat any

$_ZTS6Circle = comdat any

@global_array = dso_local global <{ i32, i32, i32, [13 x i32] }> <{ i32 1, i32 2, i32 3, [13 x i32] zeroinitializer }>, align 16, !dbg !0, !guid !42
@ptr_into_array = dso_local local_unnamed_addr global ptr getelementptr inbounds nuw (i8, ptr @global_array, i64 12), align 8, !dbg !12, !guid !43
@in_section = dso_local local_unnamed_addr global i32 5, section ".mydata", align 4, !dbg !16, !guid !44
@computed.labels = internal unnamed_addr constant [3 x ptr] [ptr blockaddress(@computed, %8), ptr blockaddress(@computed, %6), ptr blockaddress(@computed, %7)], align 16, !dbg !45, !guid !56
@atomic_counter = dso_local global i32 0, align 4, !dbg !29, !guid !57
@operations = dso_local local_unnamed_addr constant [2 x ptr] [ptr @helper, ptr @asm_increment], align 16, !dbg !18, !guid !58
@external_value = external local_unnamed_addr global i32, align 4
@tls_counter = dso_local thread_local local_unnamed_addr global i32 0, align 4, !dbg !27, !guid !59
@message = internal unnamed_addr constant [22 x i8] c"kinds of instructions\00", align 16, !dbg !32, !guid !60
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @_GLOBAL__sub_I_shapes.cpp, ptr null }], !guid !61
@_ZN6Square9destroyedE = dso_local global i32 0, align 4, !dbg !62, !guid !150
@counter = dso_local global i32 0, align 4, !dbg !72, !guid !151
@_ZTI7Failure = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (i8, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 16), ptr @_ZTS7Failure }, comdat, align 8, !guid !152
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS7Failure = linkonce_odr dso_local constant [9 x i8] c"7Failure\00", comdat, align 1, !guid !153
@_ZL4unit = internal global %struct.Circle zeroinitializer, align 8, !dbg !74, !guid !154
@__dso_handle = external hidden global i8
@_ZL5table = internal constant [2 x ptr] [ptr @_Z7guardedi, ptr @_ZN6detail5twiceEi], align 16, !dbg !143, !guid !155
@_ZTV6Square = linkonce_odr dso_local constant { [6 x ptr] } { [6 x ptr] [ptr null, ptr @_ZTI6Square, ptr @_ZN6SquareD2Ev, ptr @_ZN6SquareD0Ev, ptr @_ZNK6Square4areaEv, ptr @_ZNK6Square4nameEv] }, comdat, align 8, !dbg !109, !guid !156
@_ZTI6Square = linkonce_odr dso_local constant { ptr, ptr, ptr } { ptr getelementptr inbounds (i8, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 16), ptr @_ZTS6Square, ptr @_ZTI5Shape }, comdat, align 8, !guid !157
@_ZTVN10__cxxabiv120__si_class_type_infoE = external global [0 x ptr]
@_ZTS6Square = linkonce_odr dso_local constant [8 x i8] c"6Square\00", comdat, align 1, !guid !158
@_ZTI5Shape = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (i8, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 16), ptr @_ZTS5Shape }, comdat, align 8, !guid !159
@_ZTS5Shape = linkonce_odr dso_local constant [7 x i8] c"5Shape\00", comdat, align 1, !guid !160
@_ZTV5Shape = linkonce_odr dso_local constant { [6 x ptr] } { [6 x ptr] [ptr null, ptr @_ZTI5Shape, ptr @_ZN5ShapeD2Ev, ptr @_ZN5ShapeD0Ev, ptr @__cxa_pure_virtual, ptr @_ZNK5Shape4nameEv] }, comdat, align 8, !dbg !132, !guid !161
@.str = private unnamed_addr constant [6 x i8] c"shape\00", align 1, !dbg !135, !guid !162
@_ZTV6Circle = linkonce_odr dso_local constant { [6 x ptr] } { [6 x ptr] [ptr null, ptr @_ZTI6Circle, ptr @_ZN6CircleD2Ev, ptr @_ZN6CircleD0Ev, ptr @_ZNK6Circle4areaEv, ptr @_ZNK5Shape4nameEv] }, comdat, align 8, !dbg !140, !guid !163
@_ZTI6Circle = linkonce_odr dso_local constant { ptr, ptr, ptr } { ptr getelementptr inbounds (i8, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 16), ptr @_ZTS6Circle, ptr @_ZTI5Shape }, comdat, align 8, !guid !164
@_ZTS6Circle = linkonce_odr dso_local constant [8 x i8] c"6Circle\00", comdat, align 1, !guid !165
@.str.1 = private unnamed_addr constant [7 x i8] c"square\00", align 1, !dbg !145, !guid !166

@alias_function = dso_local alias i32 (), ptr @alias_target

@ifunc_function = dso_local ifunc i32 (), ptr @resolve

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define internal i32 @helper(i32 noundef %0) #0 !dbg !182 !guid !185 {
    #dbg_value(i32 %0, !184, !DIExpression(), !186)
  %2 = mul nsw i32 %0, 3, !dbg !187
  ret i32 %2, !dbg !188
}

; Function Attrs: nofree noinline nosync nounwind memory(none) uwtable
define dso_local i32 @asm_increment(i32 noundef %0) #1 !dbg !189 !guid !193 {
    #dbg_value(i32 %0, !191, !DIExpression(), !194)
  %2 = tail call i32 asm "leal 1($1), $0", "=r,r,~{dirflag},~{fpsr},~{flags}"(i32 %0) #19, !dbg !195, !srcloc !196
    #dbg_value(i32 %2, !192, !DIExpression(), !194)
  ret i32 %2, !dbg !197
}

; Function Attrs: nofree noinline norecurse nosync nounwind uwtable
define dso_local i32 @sum_va(i32 noundef %0, ...) local_unnamed_addr #2 !dbg !198 !guid !219 {
  %2 = alloca [1 x %struct.__va_list_tag], align 16, !DIAssignID !220
    #dbg_assign(i1 poison, !203, !DIExpression(), !220, ptr %2, !DIExpression(), !221)
    #dbg_value(i32 %0, !202, !DIExpression(), !221)
  call void @llvm.lifetime.start.p0(ptr nonnull %2), !dbg !222
  call void @llvm.va_start.p0(ptr nonnull %2), !dbg !223
    #dbg_value(i32 0, !216, !DIExpression(), !221)
    #dbg_value(i32 0, !217, !DIExpression(), !224)
    #dbg_value(i32 0, !217, !DIExpression(), !224)
    #dbg_value(i32 0, !216, !DIExpression(), !221)
  %3 = icmp sgt i32 %0, 0, !dbg !225
  br i1 %3, label %4, label %10, !dbg !227

4:                                                ; preds = %1
  %5 = load i32, ptr %2, align 16
  %6 = getelementptr inbounds nuw i8, ptr %2, i64 8
  %7 = getelementptr inbounds nuw i8, ptr %2, i64 16
  %8 = load ptr, ptr %7, align 16
  %9 = load ptr, ptr %6, align 8
  br label %12, !dbg !227

10:                                               ; preds = %24, %1
  %11 = phi i32 [ 0, %1 ], [ %29, %24 ], !dbg !221
  call void @llvm.va_end.p0(ptr %2), !dbg !228
  call void @llvm.lifetime.end.p0(ptr nonnull %2), !dbg !229
  ret i32 %11, !dbg !230

12:                                               ; preds = %4, %24
  %13 = phi ptr [ %9, %4 ], [ %25, %24 ]
  %14 = phi i32 [ 0, %4 ], [ %30, %24 ]
  %15 = phi i32 [ 0, %4 ], [ %29, %24 ]
  %16 = phi i32 [ %5, %4 ], [ %26, %24 ]
    #dbg_value(i32 %14, !217, !DIExpression(), !224)
    #dbg_value(i32 %15, !216, !DIExpression(), !221)
  %17 = icmp ult i32 %16, 41, !dbg !231
  br i1 %17, label %18, label %22, !dbg !231

18:                                               ; preds = %12
  %19 = zext nneg i32 %16 to i64, !dbg !231
  %20 = getelementptr i8, ptr %8, i64 %19, !dbg !231
  %21 = add nuw nsw i32 %16, 8, !dbg !231
  store i32 %21, ptr %2, align 16, !dbg !231, !DIAssignID !232
    #dbg_assign(i32 %21, !203, !DIExpression(DW_OP_LLVM_fragment, 0, 32), !232, ptr %2, !DIExpression(), !221)
  br label %24, !dbg !231

22:                                               ; preds = %12
  %23 = getelementptr i8, ptr %13, i64 8, !dbg !231
  store ptr %23, ptr %6, align 8, !dbg !231, !DIAssignID !233
    #dbg_assign(ptr %23, !203, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !233, ptr %6, !DIExpression(), !221)
  br label %24, !dbg !231

24:                                               ; preds = %22, %18
  %25 = phi ptr [ %13, %18 ], [ %23, %22 ]
  %26 = phi i32 [ %21, %18 ], [ %16, %22 ]
  %27 = phi ptr [ %20, %18 ], [ %13, %22 ], !dbg !231
  %28 = load i32, ptr %27, align 4, !dbg !231, !tbaa !234
  %29 = add nsw i32 %28, %15, !dbg !235
    #dbg_value(i32 %29, !216, !DIExpression(), !221)
  %30 = add nuw nsw i32 %14, 1, !dbg !236
    #dbg_value(i32 %30, !217, !DIExpression(), !224)
  %31 = icmp eq i32 %30, %0, !dbg !237
  br i1 %31, label %10, label %12, !dbg !238, !llvm.loop !239
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(ptr captures(none)) #3

; Function Attrs: nocallback nofree nosync nounwind willreturn
declare void @llvm.va_start.p0(ptr) #4

; Function Attrs: nocallback nofree nosync nounwind willreturn
declare void @llvm.va_end.p0(ptr) #4

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(ptr captures(none)) #3

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local <4 x float> @mix(<4 x float> noundef %0, <4 x float> noundef %1) local_unnamed_addr #5 !dbg !244 !guid !254 {
    #dbg_value(<4 x float> %0, !252, !DIExpression(), !255)
    #dbg_value(<4 x float> %1, !253, !DIExpression(), !255)
  %3 = shufflevector <4 x float> %0, <4 x float> %1, <4 x i32> <i32 0, i32 5, i32 2, i32 7>, !dbg !256
  %4 = shufflevector <4 x float> %0, <4 x float> poison, <4 x i32> <i32 1, i32 1, i32 1, i32 1>, !dbg !257
  %5 = fmul <4 x float> %4, %3, !dbg !258
  ret <4 x float> %5, !dbg !259
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local i32 @dispatch(i32 noundef %0, i32 noundef %1, i32 noundef %2) local_unnamed_addr #0 !dbg !260 !guid !267 {
    #dbg_value(i32 %0, !264, !DIExpression(), !268)
    #dbg_value(i32 %1, !265, !DIExpression(), !268)
    #dbg_value(i32 %2, !266, !DIExpression(), !268)
  switch i32 %0, label %17 [
    i32 0, label %4
    i32 1, label %6
    i32 2, label %8
    i32 3, label %10
    i32 7, label %14
  ], !dbg !269

4:                                                ; preds = %3
  %5 = add nsw i32 %2, %1, !dbg !270
  br label %17, !dbg !272

6:                                                ; preds = %3
  %7 = sub nsw i32 %1, %2, !dbg !273
  br label %17, !dbg !274

8:                                                ; preds = %3
  %9 = mul nsw i32 %2, %1, !dbg !275
  br label %17, !dbg !276

10:                                               ; preds = %3
  %11 = icmp eq i32 %2, 0, !dbg !277
  br i1 %11, label %17, label %12, !dbg !278

12:                                               ; preds = %10
  %13 = sdiv i32 %1, %2, !dbg !279
  br label %17, !dbg !280

14:                                               ; preds = %3
  %15 = and i32 %2, 31, !dbg !281
  %16 = shl i32 %1, %15, !dbg !282
  br label %17, !dbg !283

17:                                               ; preds = %3, %12, %10, %14, %8, %6, %4
  %18 = phi i32 [ 0, %10 ], [ %5, %4 ], [ %7, %6 ], [ %9, %8 ], [ %16, %14 ], [ %13, %12 ], [ -1, %3 ], !dbg !284
  ret i32 %18, !dbg !285
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local range(i32 10, 31) i32 @computed(i32 noundef %0) local_unnamed_addr #0 !dbg !47 !guid !286 {
    #dbg_value(i32 %0, !49, !DIExpression(), !287)
  %2 = srem i32 %0, 3, !dbg !288
  %3 = sext i32 %2 to i64, !dbg !289
  %4 = getelementptr inbounds [8 x i8], ptr @computed.labels, i64 %3, !dbg !289
  %5 = load ptr, ptr %4, align 8, !dbg !289, !tbaa !290
  indirectbr ptr %5, [label %8, label %6, label %7]

6:                                                ; preds = %1
    #dbg_label(!51, !292)
  br label %8, !dbg !293

7:                                                ; preds = %1
    #dbg_label(!52, !294)
  br label %8, !dbg !295

8:                                                ; preds = %1, %7, %6
  %9 = phi i32 [ 30, %7 ], [ 20, %6 ], [ 10, %1 ], !dbg !287
  ret i32 %9, !dbg !296
}

; Function Attrs: mustprogress noinline norecurse nounwind willreturn uwtable
define dso_local i32 @atomics(ptr nofree noundef captures(none) %0) local_unnamed_addr #6 !dbg !297 !guid !304 {
    #dbg_value(ptr %0, !301, !DIExpression(), !305)
  %2 = atomicrmw add ptr %0, i32 2 seq_cst, align 4, !dbg !306
    #dbg_value(i32 %2, !302, !DIExpression(), !305)
    #dbg_value(i32 %2, !303, !DIExpression(), !305)
  %3 = cmpxchg ptr %0, i32 %2, i32 7 acq_rel acquire, align 4, !dbg !307
  %4 = extractvalue { i32, i1 } %3, 0
    #dbg_value(i32 %4, !303, !DIExpression(), !305)
  fence seq_cst, !dbg !308
  %5 = load atomic i32, ptr %0 acquire, align 4, !dbg !309
  %6 = add nsw i32 %5, 1, !dbg !310
  store atomic i32 %6, ptr %0 release, align 4, !dbg !311
  %7 = atomicrmw add ptr @atomic_counter, i32 1 seq_cst, align 4, !dbg !312
  %8 = add nsw i32 %7, %4, !dbg !313
  ret i32 %8, !dbg !314
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef double @convert(i64 noundef %0, float noundef %1, i8 noundef zeroext %2) local_unnamed_addr #0 !dbg !315 !guid !323 {
    #dbg_value(i64 %0, !320, !DIExpression(), !324)
    #dbg_value(float %1, !321, !DIExpression(), !324)
    #dbg_value(i8 %2, !322, !DIExpression(), !324)
  %4 = sitofp i64 %0 to double, !dbg !325
  %5 = fpext float %1 to double, !dbg !326
  %6 = fadd double %4, %5, !dbg !327
  %7 = uitofp i8 %2 to double, !dbg !328
  %8 = fadd double %6, %7, !dbg !329
  %9 = trunc i64 %0 to i16, !dbg !330
  %10 = sitofp i16 %9 to double, !dbg !331
  %11 = fadd double %8, %10, !dbg !332
  ret double %11, !dbg !333
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local { i32, i64 } @make_pair(i32 noundef %0, i64 noundef %1) local_unnamed_addr #0 !dbg !334 !guid !345 {
    #dbg_value(i32 %0, !342, !DIExpression(), !346)
    #dbg_value(i64 %1, !343, !DIExpression(), !346)
    #dbg_value(i32 %0, !344, !DIExpression(DW_OP_LLVM_fragment, 0, 32), !346)
    #dbg_value(i32 0, !344, !DIExpression(DW_OP_LLVM_fragment, 32, 32), !346)
  %3 = shl nsw i64 %1, 1, !dbg !347
    #dbg_value(i64 %3, !344, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !346)
  %4 = insertvalue { i32, i64 } poison, i32 %0, 0, !dbg !348
  %5 = insertvalue { i32, i64 } %4, i64 %3, 1, !dbg !348
  ret { i32, i64 } %5, !dbg !349
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef i32 @minimum(i32 noundef %0, i32 noundef %1) local_unnamed_addr #0 !dbg !350 !guid !356 {
    #dbg_value(i32 %0, !354, !DIExpression(), !357)
    #dbg_value(i32 %1, !355, !DIExpression(), !357)
  %3 = tail call i32 @llvm.smin.i32(i32 %0, i32 %1), !dbg !358
  ret i32 %3, !dbg !359
}

; Function Attrs: nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none)
declare i32 @llvm.smin.i32(i32, i32) #7

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local range(i32 0, 64) i32 @bits(i32 noundef %0) local_unnamed_addr #0 !dbg !360 !guid !365 {
    #dbg_value(i32 %0, !364, !DIExpression(), !366)
  %2 = tail call range(i32 0, 33) i32 @llvm.ctpop.i32(i32 %0), !dbg !367
  %3 = or i32 %0, 1, !dbg !368
  %4 = tail call range(i32 0, 32) i32 @llvm.ctlz.i32(i32 %3, i1 true), !dbg !369
  %5 = add nuw nsw i32 %4, %2, !dbg !370
  ret i32 %5, !dbg !371
}

; Function Attrs: nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none)
declare i32 @llvm.ctpop.i32(i32) #7

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare i32 @llvm.ctlz.i32(i32, i1 immarg) #8

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local noundef float @negate(float noundef %0) local_unnamed_addr #0 !dbg !372 !guid !377 {
    #dbg_value(float %0, !376, !DIExpression(), !378)
  %2 = fneg float %0, !dbg !379
  ret float %2, !dbg !380
}

; Function Attrs: nounwind uwtable
define weak dso_local i32 @weak_function() local_unnamed_addr #9 !dbg !381 !guid !382 {
  ret i32 7, !dbg !383
}

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable
define dso_local i32 @alias_target() #10 !dbg !384 !guid !385 {
  %1 = tail call i32 @helper(i32 noundef 1), !dbg !386
  %2 = tail call i32 @helper(i32 noundef 2), !dbg !387
  %3 = add nsw i32 %2, %1, !dbg !388
  ret i32 %3, !dbg !389
}

; Function Attrs: nounwind uwtable
define dso_local i32 @kinds_main(i32 noundef %0) local_unnamed_addr #11 !dbg !390 !guid !397 {
    #dbg_value(i32 %0, !392, !DIExpression(), !398)
    #dbg_value(<4 x float> <float 1.000000e+00, float 2.000000e+00, float 3.000000e+00, float 4.000000e+00>, !393, !DIExpression(), !398)
  %2 = tail call <4 x float> @mix(<4 x float> noundef <float 1.000000e+00, float 2.000000e+00, float 3.000000e+00, float 4.000000e+00>, <4 x float> noundef <float 1.000000e+00, float 2.000000e+00, float 3.000000e+00, float 4.000000e+00>), !dbg !399
    #dbg_value(<4 x float> %2, !394, !DIExpression(), !398)
  %3 = sext i32 %0 to i64, !dbg !400
  %4 = tail call { i32, i64 } @make_pair(i32 noundef %0, i64 noundef %3), !dbg !401
  %5 = extractvalue { i32, i64 } %4, 0, !dbg !402
    #dbg_value(i32 %5, !395, !DIExpression(DW_OP_LLVM_fragment, 0, 32), !398)
  %6 = extractvalue { i32, i64 } %4, 1, !dbg !402
    #dbg_value(i64 %6, !395, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !398)
  %7 = tail call i32 (i32, ...) @sum_va(i32 noundef 3, i32 noundef %0, i32 noundef 2, i32 noundef 3), !dbg !403
  %8 = tail call i32 @dispatch(i32 noundef %0, i32 noundef 4, i32 noundef 5), !dbg !404
  %9 = tail call i32 @computed(i32 noundef %0), !dbg !405
  %10 = and i32 %0, 7, !dbg !406
  %11 = zext nneg i32 %10 to i64, !dbg !407
  %12 = getelementptr inbounds nuw [4 x i8], ptr @global_array, i64 %11, !dbg !407
  %13 = tail call i32 @atomics(ptr noundef nonnull %12), !dbg !408
  %14 = extractelement <4 x float> %2, i64 2, !dbg !409
  %15 = trunc i32 %0 to i8, !dbg !410
  %16 = tail call double @convert(i64 noundef %3, float noundef %14, i8 noundef zeroext %15), !dbg !411
  %17 = fptosi double %16 to i32, !dbg !412
  %18 = trunc i64 %6 to i32, !dbg !413
  %19 = tail call i32 @minimum(i32 noundef %0, i32 noundef 9), !dbg !414
  %20 = tail call i32 @bits(i32 noundef %0), !dbg !415
  %21 = sitofp i32 %0 to float, !dbg !416
  %22 = tail call float @negate(float noundef %21), !dbg !417
  %23 = fptosi float %22 to i32, !dbg !418
  %24 = tail call i32 @weak_function(), !dbg !419
  %25 = tail call i32 @helper(i32 noundef 1), !dbg !420
  %26 = tail call i32 @helper(i32 noundef 2), !dbg !422
  %27 = and i32 %0, 1, !dbg !423
  %28 = zext nneg i32 %27 to i64, !dbg !424
  %29 = getelementptr inbounds nuw [8 x i8], ptr @operations, i64 %28, !dbg !424
  %30 = load ptr, ptr %29, align 8, !dbg !424, !tbaa !290
  %31 = tail call i32 %30(i32 noundef %0) #15, !dbg !424
  %32 = load i32, ptr @external_value, align 4, !dbg !425, !tbaa !234
  %33 = tail call align 4 ptr @llvm.threadlocal.address.p0(ptr align 4 @tls_counter), !dbg !426
  %34 = load i32, ptr %33, align 4, !dbg !426, !tbaa !234
  %35 = load ptr, ptr @ptr_into_array, align 8, !dbg !427, !tbaa !428
  %36 = load i32, ptr %35, align 4, !dbg !430, !tbaa !234
  %37 = load i32, ptr @in_section, align 4, !dbg !431, !tbaa !234
  %38 = and i32 %0, 15, !dbg !432
  %39 = zext nneg i32 %38 to i64, !dbg !433
  %40 = getelementptr inbounds nuw i8, ptr @message, i64 %39, !dbg !433
  %41 = load i8, ptr %40, align 1, !dbg !433, !tbaa !434
  %42 = sext i8 %41 to i32, !dbg !433
  %43 = add i32 %7, 2, !dbg !435
  %44 = add i32 %43, %5, !dbg !436
  %45 = add i32 %44, %8, !dbg !437
  %46 = add i32 %45, %18, !dbg !438
  %47 = add i32 %46, %9, !dbg !439
  %48 = add i32 %47, %13, !dbg !440
  %49 = add i32 %48, %17, !dbg !441
  %50 = add i32 %49, %19, !dbg !442
  %51 = add i32 %50, %20, !dbg !443
  %52 = add i32 %51, %23, !dbg !444
  %53 = add i32 %52, %24, !dbg !445
  %54 = add i32 %53, %25, !dbg !446
  %55 = add i32 %54, %26, !dbg !447
  %56 = add nsw i32 %55, %31, !dbg !448
  %57 = add nsw i32 %56, %32, !dbg !449
  %58 = add nsw i32 %57, %34, !dbg !450
  %59 = add nsw i32 %58, %36, !dbg !451
  %60 = add nsw i32 %59, %37, !dbg !452
  %61 = add nsw i32 %60, %42, !dbg !453
    #dbg_value(i32 %61, !396, !DIExpression(), !398)
  ret i32 %61, !dbg !454
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare nonnull ptr @llvm.threadlocal.address.p0(ptr nonnull) #8

; Function Attrs: disable_sanitizer_instrumentation nounwind uwtable
define internal ptr @resolve() #12 !dbg !455 !guid !458 {
  ret ptr @implementation, !dbg !459
}

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable
define internal noundef i32 @implementation() #10 !dbg !460 !guid !461 {
  ret i32 2, !dbg !462
}

; Function Attrs: noinline uwtable
define internal void @_GLOBAL__sub_I_shapes.cpp() #13 section ".text.startup" !dbg !463 !guid !466 {
  call void @__cxx_global_var_init(), !dbg !467
  ret void
}

; Function Attrs: noinline uwtable
define internal void @__cxx_global_var_init() #13 section ".text.startup" !dbg !468 !guid !471 {
  call void @_ZN6CircleC2Ed(ptr noundef nonnull align 8 dereferenceable(16) @_ZL4unit, double noundef 1.000000e+00), !dbg !472
  %1 = call i32 @__cxa_atexit(ptr @_ZN6CircleD2Ev, ptr @_ZL4unit, ptr @__dso_handle) #15, !dbg !473
  ret void, !dbg !474
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6CircleC2Ed(ptr noundef nonnull align 8 dereferenceable(16) %0, double noundef %1) unnamed_addr #14 comdat align 2 !dbg !475 !guid !476 {
  %3 = alloca ptr, align 8
  %4 = alloca double, align 8
  store ptr %0, ptr %3, align 8
    #dbg_declare(ptr %3, !477, !DIExpression(), !479)
  store double %1, ptr %4, align 8
    #dbg_declare(ptr %4, !480, !DIExpression(), !481)
  %5 = load ptr, ptr %3, align 8
  call void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %5) #15, !dbg !482
  store ptr getelementptr inbounds inrange(-16, 32) (i8, ptr @_ZTV6Circle, i64 16), ptr %5, align 8, !dbg !483
  %6 = getelementptr inbounds nuw %struct.Circle, ptr %5, i32 0, i32 1, !dbg !484
  %7 = load double, ptr %4, align 8, !dbg !485
  store double %7, ptr %6, align 8, !dbg !484
  ret void, !dbg !486
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6CircleD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !487 !guid !491 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !492, !DIExpression(), !493)
  %3 = load ptr, ptr %2, align 8
  call void @_ZN5ShapeD2Ev(ptr noundef nonnull align 8 dead_on_return(8) dereferenceable(8) %3) #15, !dbg !494
  ret void, !dbg !496
}

; Function Attrs: nounwind
declare i32 @__cxa_atexit(ptr, ptr, ptr) #15

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5ShapeD2Ev(ptr noundef nonnull align 8 dead_on_return(8) dereferenceable(8) %0) unnamed_addr #14 comdat align 2 !dbg !497 !guid !498 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !499, !DIExpression(), !501)
  %3 = load ptr, ptr %2, align 8
  ret void, !dbg !502
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #14 comdat align 2 !dbg !503 !guid !505 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !506, !DIExpression(), !507)
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds inrange(-16, 32) (i8, ptr @_ZTV5Shape, i64 16), ptr %3, align 8, !dbg !508
  ret void, !dbg !508
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6CircleD0Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !509 !guid !510 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !511, !DIExpression(), !512)
  %3 = load ptr, ptr %2, align 8
  call void @_ZN6CircleD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %3) #15, !dbg !513
  call void @_ZdlPvm(ptr noundef %3, i64 noundef 16) #20, !dbg !513
  ret void, !dbg !513
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef double @_ZNK6Circle4areaEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !514 !guid !515 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !516, !DIExpression(), !518)
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds nuw %struct.Circle, ptr %3, i32 0, i32 1, !dbg !519
  %5 = load double, ptr %4, align 8, !dbg !519
  %6 = fmul double 3.141590e+00, %5, !dbg !520
  %7 = getelementptr inbounds nuw %struct.Circle, ptr %3, i32 0, i32 1, !dbg !521
  %8 = load double, ptr %7, align 8, !dbg !521
  %9 = fmul double %6, %8, !dbg !522
  ret double %9, !dbg !523
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZNK5Shape4nameEv(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #14 comdat align 2 !dbg !524 !guid !525 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !526, !DIExpression(), !528)
  %3 = load ptr, ptr %2, align 8
  ret ptr @.str, !dbg !529
}

; Function Attrs: nobuiltin nounwind
declare void @_ZdlPvm(ptr noundef, i64 noundef) #16

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5ShapeD0Ev(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #14 comdat align 2 !dbg !530 !guid !531 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !532, !DIExpression(), !533)
  %3 = load ptr, ptr %2, align 8
  call void @llvm.trap(), !dbg !534
  unreachable, !dbg !534
}

declare void @__cxa_pure_virtual() unnamed_addr

; Function Attrs: cold noreturn nounwind memory(inaccessiblemem: write)
declare void @llvm.trap() #17

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z9may_throwi(i32 noundef %0) #18 !dbg !535 !guid !538 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
    #dbg_declare(ptr %2, !539, !DIExpression(), !540)
  %3 = load i32, ptr %2, align 4, !dbg !541
  %4 = icmp sgt i32 %3, 3, !dbg !543
  br i1 %4, label %5, label %9, !dbg !543

5:                                                ; preds = %1
  %6 = call ptr @__cxa_allocate_exception(i64 4) #15, !dbg !544
  %7 = getelementptr inbounds nuw %struct.Failure, ptr %6, i32 0, i32 0, !dbg !545
  %8 = load i32, ptr %2, align 4, !dbg !546
  store i32 %8, ptr %7, align 16, !dbg !545
  call void @__cxa_throw(ptr %6, ptr @_ZTI7Failure, ptr null) #21, !dbg !544
  unreachable, !dbg !544

9:                                                ; preds = %1
  %10 = load i32, ptr @counter, align 4, !dbg !547
  %11 = add nsw i32 %10, 1, !dbg !547
  store i32 %11, ptr @counter, align 4, !dbg !547
  ret void, !dbg !548
}

declare ptr @__cxa_allocate_exception(i64)

declare void @__cxa_throw(ptr, ptr, ptr)

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef i32 @_Z7guardedi(i32 noundef %0) #18 personality ptr @__gxx_personality_v0 !dbg !549 !guid !550 {
  %2 = alloca i32, align 4
  %3 = alloca i32, align 4
  %4 = alloca %struct.Circle, align 8
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  %7 = alloca ptr, align 8
  store i32 %0, ptr %3, align 4
    #dbg_declare(ptr %3, !551, !DIExpression(), !552)
    #dbg_declare(ptr %4, !553, !DIExpression(), !555)
  %8 = load i32, ptr %3, align 4, !dbg !556
  %9 = sitofp i32 %8 to double, !dbg !556
  invoke void @_ZN6SquareC2Ed(ptr noundef nonnull align 8 dereferenceable(16) %4, double noundef %9)
          to label %10 unwind label %16, !dbg !555

10:                                               ; preds = %1
  %11 = load i32, ptr %3, align 4, !dbg !557
  invoke void @_Z9may_throwi(i32 noundef %11)
          to label %12 unwind label %20, !dbg !558

12:                                               ; preds = %10
  %13 = invoke noundef double @_ZNK6Square4areaEv(ptr noundef nonnull align 8 dereferenceable(16) %4)
          to label %14 unwind label %20, !dbg !559

14:                                               ; preds = %12
  %15 = fptosi double %13 to i32, !dbg !560
  store i32 %15, ptr %2, align 4, !dbg !561
  call void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %4) #15, !dbg !562
  br label %40

16:                                               ; preds = %1
  %17 = landingpad { ptr, i32 }
          catch ptr @_ZTI7Failure
          catch ptr null, !dbg !563
  %18 = extractvalue { ptr, i32 } %17, 0, !dbg !563
  store ptr %18, ptr %5, align 8, !dbg !563
  %19 = extractvalue { ptr, i32 } %17, 1, !dbg !563
  store i32 %19, ptr %6, align 4, !dbg !563
  br label %24, !dbg !563

20:                                               ; preds = %12, %10
  %21 = landingpad { ptr, i32 }
          catch ptr @_ZTI7Failure
          catch ptr null, !dbg !563
  %22 = extractvalue { ptr, i32 } %21, 0, !dbg !563
  store ptr %22, ptr %5, align 8, !dbg !563
  %23 = extractvalue { ptr, i32 } %21, 1, !dbg !563
  store i32 %23, ptr %6, align 4, !dbg !563
  call void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %4) #15, !dbg !562
  br label %24, !dbg !562

24:                                               ; preds = %20, %16
  %25 = load i32, ptr %6, align 4, !dbg !564
  %26 = call i32 @llvm.eh.typeid.for.p0(ptr @_ZTI7Failure), !dbg !564
  %27 = icmp eq i32 %25, %26, !dbg !564
  br i1 %27, label %28, label %35, !dbg !564

28:                                               ; preds = %24
    #dbg_declare(ptr %7, !565, !DIExpression(), !568)
  %29 = load ptr, ptr %5, align 8, !dbg !569
  %30 = call ptr @__cxa_begin_catch(ptr %29) #15, !dbg !569
  store ptr %30, ptr %7, align 8, !dbg !569
  %31 = load ptr, ptr %7, align 8, !dbg !570, !nonnull !465, !align !572
  %32 = getelementptr inbounds nuw %struct.Failure, ptr %31, i32 0, i32 0, !dbg !573
  %33 = load i32, ptr %32, align 4, !dbg !573
  %34 = sub nsw i32 0, %33, !dbg !574
  store i32 %34, ptr %2, align 4, !dbg !575
  call void @__cxa_end_catch(), !dbg !576
  br label %40

35:                                               ; preds = %24
  %36 = load ptr, ptr %5, align 8, !dbg !577
  %37 = call ptr @__cxa_begin_catch(ptr %36) #15, !dbg !577
  store i32 -1, ptr %2, align 4, !dbg !578
  call void @__cxa_end_catch(), !dbg !580
  br label %40

38:                                               ; No predecessors!
  call void @llvm.trap(), !dbg !564
  unreachable, !dbg !564

39:                                               ; No predecessors!
  unreachable, !dbg !564

40:                                               ; preds = %28, %35, %14
  %41 = load i32, ptr %2, align 4, !dbg !581
  ret i32 %41, !dbg !581
}

declare i32 @__gxx_personality_v0(...)

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6SquareC2Ed(ptr noundef nonnull align 8 dereferenceable(16) %0, double noundef %1) unnamed_addr #14 comdat align 2 !dbg !582 !guid !583 {
  %3 = alloca ptr, align 8
  %4 = alloca double, align 8
  store ptr %0, ptr %3, align 8
    #dbg_declare(ptr %3, !584, !DIExpression(), !586)
  store double %1, ptr %4, align 8
    #dbg_declare(ptr %4, !587, !DIExpression(), !588)
  %5 = load ptr, ptr %3, align 8
  call void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %5) #15, !dbg !589
  store ptr getelementptr inbounds inrange(-16, 32) (i8, ptr @_ZTV6Square, i64 16), ptr %5, align 8, !dbg !590
  %6 = getelementptr inbounds nuw %struct.Circle, ptr %5, i32 0, i32 1, !dbg !591
  %7 = load double, ptr %4, align 8, !dbg !592
  store double %7, ptr %6, align 8, !dbg !591
  ret void, !dbg !593
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef double @_ZNK6Square4areaEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !594 !guid !595 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !596, !DIExpression(), !598)
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds nuw %struct.Circle, ptr %3, i32 0, i32 1, !dbg !599
  %5 = load double, ptr %4, align 8, !dbg !599
  %6 = getelementptr inbounds nuw %struct.Circle, ptr %3, i32 0, i32 1, !dbg !600
  %7 = load double, ptr %6, align 8, !dbg !600
  %8 = fmul double %5, %7, !dbg !601
  ret double %8, !dbg !602
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !603 !guid !604 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !605, !DIExpression(), !606)
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds inrange(-16, 32) (i8, ptr @_ZTV6Square, i64 16), ptr %3, align 8, !dbg !607
  %4 = load i32, ptr @_ZN6Square9destroyedE, align 4, !dbg !608
  %5 = add nsw i32 %4, 1, !dbg !608
  store i32 %5, ptr @_ZN6Square9destroyedE, align 4, !dbg !608
  call void @_ZN5ShapeD2Ev(ptr noundef nonnull align 8 dead_on_return(8) dereferenceable(8) %3) #15, !dbg !610
  ret void, !dbg !611
}

; Function Attrs: nounwind memory(none)
declare i32 @llvm.eh.typeid.for.p0(ptr) #19

declare ptr @__cxa_begin_catch(ptr)

declare void @__cxa_end_catch()

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6SquareD0Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !612 !guid !613 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !614, !DIExpression(), !615)
  %3 = load ptr, ptr %2, align 8
  call void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %3) #15, !dbg !616
  call void @_ZdlPvm(ptr noundef %3, i64 noundef 16) #20, !dbg !616
  ret void, !dbg !617
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZNK6Square4nameEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #14 comdat align 2 !dbg !618 !guid !619 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
    #dbg_declare(ptr %2, !620, !DIExpression(), !621)
  %3 = load ptr, ptr %2, align 8
  ret ptr @.str.1, !dbg !622
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef double @_Z5totalPP5Shapei(ptr noundef %0, i32 noundef %1) #18 !dbg !623 !guid !627 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  %5 = alloca double, align 8
  %6 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
    #dbg_declare(ptr %3, !628, !DIExpression(), !629)
  store i32 %1, ptr %4, align 4
    #dbg_declare(ptr %4, !630, !DIExpression(), !631)
    #dbg_declare(ptr %5, !632, !DIExpression(), !633)
  store double 0.000000e+00, ptr %5, align 8, !dbg !633
    #dbg_declare(ptr %6, !634, !DIExpression(), !636)
  store i32 0, ptr %6, align 4, !dbg !636
  br label %7, !dbg !637

7:                                                ; preds = %23, %2
  %8 = load i32, ptr %6, align 4, !dbg !638
  %9 = load i32, ptr %4, align 4, !dbg !640
  %10 = icmp slt i32 %8, %9, !dbg !641
  br i1 %10, label %11, label %26, !dbg !642

11:                                               ; preds = %7
  %12 = load ptr, ptr %3, align 8, !dbg !643
  %13 = load i32, ptr %6, align 4, !dbg !644
  %14 = sext i32 %13 to i64, !dbg !643
  %15 = getelementptr inbounds ptr, ptr %12, i64 %14, !dbg !643
  %16 = load ptr, ptr %15, align 8, !dbg !643
  %17 = load ptr, ptr %16, align 8, !dbg !645
  %18 = getelementptr inbounds ptr, ptr %17, i64 2, !dbg !645
  %19 = load ptr, ptr %18, align 8, !dbg !645
  %20 = call noundef double %19(ptr noundef nonnull align 8 dereferenceable(8) %16), !dbg !645
  %21 = load double, ptr %5, align 8, !dbg !646
  %22 = fadd double %21, %20, !dbg !646
  store double %22, ptr %5, align 8, !dbg !646
  br label %23, !dbg !647

23:                                               ; preds = %11
  %24 = load i32, ptr %6, align 4, !dbg !648
  %25 = add nsw i32 %24, 1, !dbg !648
  store i32 %25, ptr %6, align 4, !dbg !648
  br label %7, !dbg !649, !llvm.loop !650

26:                                               ; preds = %7
  %27 = load double, ptr %5, align 8, !dbg !652
  ret double %27, !dbg !653
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local noundef i32 @_ZN6detail5twiceEi(i32 noundef %0) #14 !dbg !654 !guid !656 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
    #dbg_declare(ptr %2, !657, !DIExpression(), !658)
  %3 = load i32, ptr %2, align 4, !dbg !659
  %4 = mul nsw i32 %3, 2, !dbg !660
  ret i32 %4, !dbg !661
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local i32 @shapes_main(i32 noundef %0) #18 personality ptr @__gxx_personality_v0 !dbg !662 !guid !663 {
  %2 = alloca i32, align 4
  %3 = alloca %struct.Circle, align 8
  %4 = alloca [2 x ptr], align 16
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
    #dbg_declare(ptr %2, !664, !DIExpression(), !665)
    #dbg_declare(ptr %3, !666, !DIExpression(), !667)
  %7 = load i32, ptr %2, align 4, !dbg !668
  %8 = sitofp i32 %7 to double, !dbg !668
  call void @_ZN6SquareC2Ed(ptr noundef nonnull align 8 dereferenceable(16) %3, double noundef %8), !dbg !667
    #dbg_declare(ptr %4, !669, !DIExpression(), !671)
  store ptr %3, ptr %4, align 8, !dbg !672
  %9 = getelementptr inbounds ptr, ptr %4, i64 1, !dbg !672
  store ptr @_ZL4unit, ptr %9, align 8, !dbg !672
  %10 = getelementptr inbounds [2 x ptr], ptr %4, i64 0, i64 0, !dbg !673
  %11 = invoke noundef double @_Z5totalPP5Shapei(ptr noundef %10, i32 noundef 2)
          to label %12 unwind label %39, !dbg !674

12:                                               ; preds = %1
  %13 = fptosi double %11 to i32, !dbg !674
  %14 = invoke noundef i32 @_Z8clamp_toIiET_S0_S0_S0_(i32 noundef %13, i32 noundef 0, i32 noundef 100)
          to label %15 unwind label %39, !dbg !675

15:                                               ; preds = %12
  %16 = load i32, ptr %2, align 4, !dbg !676
  %17 = sext i32 %16 to i64, !dbg !676
  %18 = invoke noundef i64 @_Z8clamp_toIlET_S0_S0_S0_(i64 noundef %17, i64 noundef 1, i64 noundef 5)
          to label %19 unwind label %39, !dbg !677

19:                                               ; preds = %15
  %20 = trunc i64 %18 to i32, !dbg !677
  %21 = add nsw i32 %14, %20, !dbg !678
  %22 = load i32, ptr %2, align 4, !dbg !679
  %23 = and i32 %22, 1, !dbg !680
  %24 = sext i32 %23 to i64, !dbg !681
  %25 = getelementptr inbounds [2 x ptr], ptr @_ZL5table, i64 0, i64 %24, !dbg !681
  %26 = load ptr, ptr %25, align 8, !dbg !681
  %27 = load i32, ptr %2, align 4, !dbg !682
  %28 = invoke noundef i32 %26(i32 noundef %27)
          to label %29 unwind label %39, !dbg !681

29:                                               ; preds = %19
  %30 = add nsw i32 %21, %28, !dbg !683
  %31 = invoke noundef ptr @_ZNK6Square4nameEv(ptr noundef nonnull align 8 dereferenceable(16) %3)
          to label %32 unwind label %39, !dbg !684

32:                                               ; preds = %29
  %33 = getelementptr inbounds i8, ptr %31, i64 0, !dbg !684
  %34 = load i8, ptr %33, align 1, !dbg !684
  %35 = sext i8 %34 to i32, !dbg !685
  %36 = icmp eq i32 %35, 115, !dbg !686
  %37 = zext i1 %36 to i32, !dbg !687
  %38 = add nsw i32 %30, %37, !dbg !688
  call void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %3) #15, !dbg !689
  ret i32 %38, !dbg !689

39:                                               ; preds = %29, %19, %15, %12, %1
  %40 = landingpad { ptr, i32 }
          cleanup, !dbg !689
  %41 = extractvalue { ptr, i32 } %40, 0, !dbg !689
  store ptr %41, ptr %5, align 8, !dbg !689
  %42 = extractvalue { ptr, i32 } %40, 1, !dbg !689
  store i32 %42, ptr %6, align 4, !dbg !689
  call void @_ZN6SquareD2Ev(ptr noundef nonnull align 8 dead_on_return(16) dereferenceable(16) %3) #15, !dbg !689
  br label %43, !dbg !689

43:                                               ; preds = %39
  %44 = load ptr, ptr %5, align 8, !dbg !689
  %45 = load i32, ptr %6, align 4, !dbg !689
  %46 = insertvalue { ptr, i32 } poison, ptr %44, 0, !dbg !689
  %47 = insertvalue { ptr, i32 } %46, i32 %45, 1, !dbg !689
  resume { ptr, i32 } %47, !dbg !689
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef i32 @_Z8clamp_toIiET_S0_S0_S0_(i32 noundef %0, i32 noundef %1, i32 noundef %2) #14 comdat !dbg !690 !guid !693 {
  %4 = alloca i32, align 4
  %5 = alloca i32, align 4
  %6 = alloca i32, align 4
  store i32 %0, ptr %4, align 4
    #dbg_declare(ptr %4, !694, !DIExpression(), !695)
  store i32 %1, ptr %5, align 4
    #dbg_declare(ptr %5, !696, !DIExpression(), !697)
  store i32 %2, ptr %6, align 4
    #dbg_declare(ptr %6, !698, !DIExpression(), !699)
  %7 = load i32, ptr %4, align 4, !dbg !700
  %8 = load i32, ptr %5, align 4, !dbg !701
  %9 = icmp slt i32 %7, %8, !dbg !702
  br i1 %9, label %10, label %12, !dbg !700

10:                                               ; preds = %3
  %11 = load i32, ptr %5, align 4, !dbg !703
  br label %22, !dbg !700

12:                                               ; preds = %3
  %13 = load i32, ptr %4, align 4, !dbg !704
  %14 = load i32, ptr %6, align 4, !dbg !705
  %15 = icmp sgt i32 %13, %14, !dbg !706
  br i1 %15, label %16, label %18, !dbg !704

16:                                               ; preds = %12
  %17 = load i32, ptr %6, align 4, !dbg !707
  br label %20, !dbg !704

18:                                               ; preds = %12
  %19 = load i32, ptr %4, align 4, !dbg !708
  br label %20, !dbg !704

20:                                               ; preds = %18, %16
  %21 = phi i32 [ %17, %16 ], [ %19, %18 ], !dbg !704
  br label %22, !dbg !700

22:                                               ; preds = %20, %10
  %23 = phi i32 [ %11, %10 ], [ %21, %20 ], !dbg !700
  ret i32 %23, !dbg !709
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef i64 @_Z8clamp_toIlET_S0_S0_S0_(i64 noundef %0, i64 noundef %1, i64 noundef %2) #14 comdat !dbg !710 !guid !715 {
  %4 = alloca i64, align 8
  %5 = alloca i64, align 8
  %6 = alloca i64, align 8
  store i64 %0, ptr %4, align 8
    #dbg_declare(ptr %4, !716, !DIExpression(), !717)
  store i64 %1, ptr %5, align 8
    #dbg_declare(ptr %5, !718, !DIExpression(), !719)
  store i64 %2, ptr %6, align 8
    #dbg_declare(ptr %6, !720, !DIExpression(), !721)
  %7 = load i64, ptr %4, align 8, !dbg !722
  %8 = load i64, ptr %5, align 8, !dbg !723
  %9 = icmp slt i64 %7, %8, !dbg !724
  br i1 %9, label %10, label %12, !dbg !722

10:                                               ; preds = %3
  %11 = load i64, ptr %5, align 8, !dbg !725
  br label %22, !dbg !722

12:                                               ; preds = %3
  %13 = load i64, ptr %4, align 8, !dbg !726
  %14 = load i64, ptr %6, align 8, !dbg !727
  %15 = icmp sgt i64 %13, %14, !dbg !728
  br i1 %15, label %16, label %18, !dbg !726

16:                                               ; preds = %12
  %17 = load i64, ptr %6, align 8, !dbg !729
  br label %20, !dbg !726

18:                                               ; preds = %12
  %19 = load i64, ptr %4, align 8, !dbg !730
  br label %20, !dbg !726

20:                                               ; preds = %18, %16
  %21 = phi i64 [ %17, %16 ], [ %19, %18 ], !dbg !726
  br label %22, !dbg !722

22:                                               ; preds = %20, %10
  %23 = phi i64 [ %11, %10 ], [ %21, %20 ], !dbg !722
  ret i64 %23, !dbg !731
}

attributes #0 = { mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nofree noinline nosync nounwind memory(none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #2 = { nofree noinline norecurse nosync nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #4 = { nocallback nofree nosync nounwind willreturn }
attributes #5 = { mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) uwtable "min-legal-vector-width"="128" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { mustprogress noinline norecurse nounwind willreturn uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #7 = { nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none) }
attributes #8 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #9 = { nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #10 = { mustprogress nofree norecurse nosync nounwind willreturn memory(none) uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #11 = { nounwind uwtable "min-legal-vector-width"="128" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #12 = { disable_sanitizer_instrumentation nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #13 = { noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #14 = { mustprogress noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #15 = { nounwind }
attributes #16 = { nobuiltin nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #17 = { cold noreturn nounwind memory(inaccessiblemem: write) }
attributes #18 = { mustprogress noinline optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #19 = { nounwind memory(none) }
attributes #20 = { builtin nounwind }
attributes #21 = { noreturn }

!llvm.dbg.cu = !{!2, !64}
!llvm.ident = !{!167}
!llvm.errno.tbaa = !{!168}
!llvm.module.flags = !{!173, !174, !175, !176, !177, !178, !179, !180, !181}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "global_array", scope: !2, file: !14, line: 10, type: !39, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C11, file: !3, producer: "clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !11, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "R:\\tools\\bitcode\\kinds.c", directory: "R:\\target\\fixtures\\bitcode", checksumkind: CSK_MD5, checksum: "eb806a2a69008090eda09adc6b3c6113")
!4 = !{!5, !6, !7, !8, !9, !10}
!5 = !DIBasicType(name: "double", size: 64, encoding: DW_ATE_float)
!6 = !DIBasicType(name: "float", size: 32, encoding: DW_ATE_float)
!7 = !DIBasicType(name: "short", size: 16, encoding: DW_ATE_signed)
!8 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!9 = !DIBasicType(name: "unsigned char", size: 8, encoding: DW_ATE_unsigned_char)
!10 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!11 = !{!0, !12, !16, !18, !27, !29, !32}
!12 = !DIGlobalVariableExpression(var: !13, expr: !DIExpression())
!13 = distinct !DIGlobalVariable(name: "ptr_into_array", scope: !2, file: !14, line: 11, type: !15, isLocal: false, isDefinition: true)
!14 = !DIFile(filename: "R:\\tools\\bitcode\\kinds.c", directory: "", checksumkind: CSK_MD5, checksum: "eb806a2a69008090eda09adc6b3c6113")
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !8, size: 64)
!16 = !DIGlobalVariableExpression(var: !17, expr: !DIExpression())
!17 = distinct !DIGlobalVariable(name: "in_section", scope: !2, file: !14, line: 12, type: !8, isLocal: false, isDefinition: true)
!18 = !DIGlobalVariableExpression(var: !19, expr: !DIExpression())
!19 = distinct !DIGlobalVariable(name: "operations", scope: !2, file: !14, line: 110, type: !20, isLocal: false, isDefinition: true)
!20 = !DICompositeType(tag: DW_TAG_array_type, baseType: !21, size: 128, elements: !25)
!21 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !22)
!22 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !23, size: 64)
!23 = !DISubroutineType(types: !24)
!24 = !{!8, !8}
!25 = !{!26}
!26 = !DISubrange(count: 2)
!27 = !DIGlobalVariableExpression(var: !28, expr: !DIExpression())
!28 = distinct !DIGlobalVariable(name: "tls_counter", scope: !2, file: !14, line: 13, type: !8, isLocal: false, isDefinition: true)
!29 = !DIGlobalVariableExpression(var: !30, expr: !DIExpression())
!30 = distinct !DIGlobalVariable(name: "atomic_counter", scope: !2, file: !14, line: 14, type: !31, isLocal: false, isDefinition: true)
!31 = !DIDerivedType(tag: DW_TAG_atomic_type, baseType: !8)
!32 = !DIGlobalVariableExpression(var: !33, expr: !DIExpression())
!33 = distinct !DIGlobalVariable(name: "message", scope: !2, file: !14, line: 16, type: !34, isLocal: true, isDefinition: true)
!34 = !DICompositeType(tag: DW_TAG_array_type, baseType: !35, size: 176, elements: !37)
!35 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !36)
!36 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!37 = !{!38}
!38 = !DISubrange(count: 22)
!39 = !DICompositeType(tag: DW_TAG_array_type, baseType: !8, size: 512, elements: !40)
!40 = !{!41}
!41 = !DISubrange(count: 16)
!42 = !{i64 -6472432288142568936}
!43 = !{i64 -4985384248457520330}
!44 = !{i64 8695581679798269916}
!45 = !DIGlobalVariableExpression(var: !46, expr: !DIExpression())
!46 = distinct !DIGlobalVariable(name: "labels", scope: !47, file: !14, line: 55, type: !53, isLocal: true, isDefinition: true)
!47 = distinct !DISubprogram(name: "computed", scope: !14, file: !14, line: 54, type: !23, scopeLine: 54, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !48, keyInstructions: true)
!48 = !{!49, !45, !50, !51, !52}
!49 = !DILocalVariable(name: "i", arg: 1, scope: !47, file: !14, line: 54, type: !8)
!50 = !DILabel(scope: !47, name: "zero", file: !14, line: 57, column: 1)
!51 = !DILabel(scope: !47, name: "one", file: !14, line: 59, column: 1)
!52 = !DILabel(scope: !47, name: "two", file: !14, line: 61, column: 1)
!53 = !DICompositeType(tag: DW_TAG_array_type, baseType: !10, size: 192, elements: !54)
!54 = !{!55}
!55 = !DISubrange(count: 3)
!56 = !{i64 -7351520744111749626}
!57 = !{i64 -2824719618367536262}
!58 = !{i64 -8471369405859620422}
!59 = !{i64 -85048640574315108}
!60 = !{i64 -5703525236914238895}
!61 = !{i64 2412314959268824392}
!62 = !DIGlobalVariableExpression(var: !63, expr: !DIExpression())
!63 = distinct !DIGlobalVariable(name: "destroyed", linkageName: "_ZN6Square9destroyedE", scope: !64, file: !68, line: 21, type: !8, isLocal: false, isDefinition: true, declaration: !116)
!64 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !65, producer: "clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !66, globals: !71, splitDebugInlining: false, nameTableKind: None)
!65 = !DIFile(filename: "R:\\tools\\bitcode\\shapes.cpp", directory: "R:\\target\\fixtures\\bitcode", checksumkind: CSK_MD5, checksum: "34131411e08f0b076252a6c353f4ff80")
!66 = !{!67, !8}
!67 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Failure", file: !68, line: 33, size: 32, flags: DIFlagTypePassByValue, elements: !69, identifier: "_ZTS7Failure")
!68 = !DIFile(filename: "R:\\tools\\bitcode\\shapes.cpp", directory: "", checksumkind: CSK_MD5, checksum: "34131411e08f0b076252a6c353f4ff80")
!69 = !{!70}
!70 = !DIDerivedType(tag: DW_TAG_member, name: "code", scope: !67, file: !68, line: 34, baseType: !8, size: 32)
!71 = !{!62, !72, !74, !109, !132, !135, !140, !143, !145}
!72 = !DIGlobalVariableExpression(var: !73, expr: !DIExpression())
!73 = distinct !DIGlobalVariable(name: "counter", scope: !64, file: !68, line: 37, type: !8, isLocal: false, isDefinition: true)
!74 = !DIGlobalVariableExpression(var: !75, expr: !DIExpression())
!75 = distinct !DIGlobalVariable(name: "unit", linkageName: "_ZL4unit", scope: !64, file: !68, line: 57, type: !76, isLocal: true, isDefinition: true)
!76 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Circle", file: !68, line: 23, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !77, vtableHolder: !79, identifier: "_ZTS6Circle")
!77 = !{!78, !99, !100, !104}
!78 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !76, baseType: !79, extraData: i32 0)
!79 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Shape", file: !68, line: 6, size: 64, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !80, vtableHolder: !79, identifier: "_ZTS5Shape")
!80 = !{!81, !86, !90, !95}
!81 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Shape", scope: !68, file: !68, baseType: !82, size: 64, flags: DIFlagArtificial)
!82 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !83, size: 64)
!83 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "__vtbl_ptr_type", baseType: !84, size: 64)
!84 = !DISubroutineType(types: !85)
!85 = !{!8}
!86 = !DISubprogram(name: "~Shape", linkageName: "_ZN5ShapeD4Ev", scope: !79, file: !68, line: 7, type: !87, scopeLine: 7, containingType: !79, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!87 = !DISubroutineType(types: !88)
!88 = !{null, !89}
!89 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !79, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!90 = !DISubprogram(name: "area", linkageName: "_ZNK5Shape4areaEv", scope: !79, file: !68, line: 8, type: !91, scopeLine: 8, containingType: !79, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagPureVirtual)
!91 = !DISubroutineType(types: !92)
!92 = !{!5, !93}
!93 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !94, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!94 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !79)
!95 = !DISubprogram(name: "name", linkageName: "_ZNK5Shape4nameEv", scope: !79, file: !68, line: 9, type: !96, scopeLine: 9, containingType: !79, virtualIndex: 3, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!96 = !DISubroutineType(types: !97)
!97 = !{!98, !93}
!98 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !35, size: 64)
!99 = !DIDerivedType(tag: DW_TAG_member, name: "radius", scope: !76, file: !68, line: 24, baseType: !5, size: 64, offset: 64)
!100 = !DISubprogram(name: "Circle", linkageName: "_ZN6CircleC4Ed", scope: !76, file: !68, line: 25, type: !101, scopeLine: 25, flags: DIFlagExplicit | DIFlagPrototyped, spFlags: 0)
!101 = !DISubroutineType(types: !102)
!102 = !{null, !103, !5}
!103 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !76, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!104 = !DISubprogram(name: "area", linkageName: "_ZNK6Circle4areaEv", scope: !76, file: !68, line: 26, type: !105, scopeLine: 26, containingType: !76, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!105 = !DISubroutineType(types: !106)
!106 = !{!5, !107}
!107 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !108, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!108 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !76)
!109 = !DIGlobalVariableExpression(var: !110, expr: !DIExpression())
!110 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTV6Square", scope: !64, file: !68, type: !10, isLocal: false, isDefinition: true, declaration: !111, align: 64)
!111 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !112, file: !68, baseType: !10, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!112 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Square", file: !68, line: 12, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !113, vtableHolder: !79, identifier: "_ZTS6Square")
!113 = !{!114, !115, !116, !117, !121, !124, !129}
!114 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !112, baseType: !79, extraData: i32 0)
!115 = !DIDerivedType(tag: DW_TAG_member, name: "side", scope: !112, file: !68, line: 13, baseType: !5, size: 64, offset: 64)
!116 = !DIDerivedType(tag: DW_TAG_variable, name: "destroyed", scope: !112, file: !68, line: 18, baseType: !8, flags: DIFlagStaticMember)
!117 = !DISubprogram(name: "Square", linkageName: "_ZN6SquareC4Ed", scope: !112, file: !68, line: 14, type: !118, scopeLine: 14, flags: DIFlagExplicit | DIFlagPrototyped, spFlags: 0)
!118 = !DISubroutineType(types: !119)
!119 = !{null, !120, !5}
!120 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !112, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!121 = !DISubprogram(name: "~Square", linkageName: "_ZN6SquareD4Ev", scope: !112, file: !68, line: 15, type: !122, scopeLine: 15, containingType: !112, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!122 = !DISubroutineType(types: !123)
!123 = !{null, !120}
!124 = !DISubprogram(name: "area", linkageName: "_ZNK6Square4areaEv", scope: !112, file: !68, line: 16, type: !125, scopeLine: 16, containingType: !112, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!125 = !DISubroutineType(types: !126)
!126 = !{!5, !127}
!127 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !128, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!128 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !112)
!129 = !DISubprogram(name: "name", linkageName: "_ZNK6Square4nameEv", scope: !112, file: !68, line: 17, type: !130, scopeLine: 17, containingType: !112, virtualIndex: 3, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!130 = !DISubroutineType(types: !131)
!131 = !{!98, !127}
!132 = !DIGlobalVariableExpression(var: !133, expr: !DIExpression())
!133 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTV5Shape", scope: !64, file: !68, type: !10, isLocal: false, isDefinition: true, declaration: !134, align: 64)
!134 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !79, file: !68, baseType: !10, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!135 = !DIGlobalVariableExpression(var: !136, expr: !DIExpression())
!136 = distinct !DIGlobalVariable(scope: null, file: !68, line: 9, type: !137, isLocal: true, isDefinition: true)
!137 = !DICompositeType(tag: DW_TAG_array_type, baseType: !35, size: 48, elements: !138)
!138 = !{!139}
!139 = !DISubrange(count: 6)
!140 = !DIGlobalVariableExpression(var: !141, expr: !DIExpression())
!141 = distinct !DIGlobalVariable(name: "__clang_vtable", linkageName: "_ZTV6Circle", scope: !64, file: !68, type: !10, isLocal: false, isDefinition: true, declaration: !142, align: 64)
!142 = !DIDerivedType(tag: DW_TAG_variable, name: "__clang_vtable", scope: !76, file: !68, baseType: !10, flags: DIFlagPrivate | DIFlagArtificial | DIFlagStaticMember)
!143 = !DIGlobalVariableExpression(var: !144, expr: !DIExpression())
!144 = distinct !DIGlobalVariable(name: "table", linkageName: "_ZL5table", scope: !64, file: !68, line: 70, type: !20, isLocal: true, isDefinition: true)
!145 = !DIGlobalVariableExpression(var: !146, expr: !DIExpression())
!146 = distinct !DIGlobalVariable(scope: null, file: !68, line: 17, type: !147, isLocal: true, isDefinition: true)
!147 = !DICompositeType(tag: DW_TAG_array_type, baseType: !35, size: 56, elements: !148)
!148 = !{!149}
!149 = !DISubrange(count: 7)
!150 = !{i64 -827659308787096585}
!151 = !{i64 -6147318721905464440}
!152 = !{i64 -1813650839630248595}
!153 = !{i64 284248576444368778}
!154 = !{i64 3022706188840299914}
!155 = !{i64 6304038275714963678}
!156 = !{i64 -6446291035992575723}
!157 = !{i64 -5216328207856190479}
!158 = !{i64 6480562933840436825}
!159 = !{i64 -3912177334855780287}
!160 = !{i64 -3522872598443379430}
!161 = !{i64 -8045501531521113930}
!162 = !{i64 4019575412747641343}
!163 = !{i64 2121872793755164183}
!164 = !{i64 -1952536205641117231}
!165 = !{i64 -7556237313662267981}
!166 = !{i64 2178438265338974628}
!167 = !{!"clang version 24.0.0git (https://github.com/llvm/llvm-project.git c74b358f44c31e3615fe942556a41be8c9a8d877)"}
!168 = !{!169, !170, i64 0}
!169 = !{!"__libc_errno", !170, i64 0}
!170 = !{!"int", !171, i64 0}
!171 = !{!"omnipotent char", !172, i64 0}
!172 = !{!"Simple C/C++ TBAA"}
!173 = !{i32 7, !"Dwarf Version", i32 5}
!174 = !{i32 2, !"Debug Info Version", i32 3}
!175 = !{i32 2, !"debugger-tuning", !"gdb"}
!176 = !{i32 8, !"PIC Level", i32 2}
!177 = !{i32 7, !"PIE Level", i32 2}
!178 = !{i32 7, !"uwtable", i32 2}
!179 = !{i32 7, !"debug-info-assignment-tracking", i1 true}
!180 = !{i32 7, !"frame-pointer", i32 2}
!181 = !{i32 1, !"EnableSplitLTOUnit", i32 0}
!182 = distinct !DISubprogram(name: "helper", scope: !14, file: !14, line: 101, type: !23, scopeLine: 101, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !183, keyInstructions: true)
!183 = !{!184}
!184 = !DILocalVariable(name: "x", arg: 1, scope: !182, file: !14, line: 101, type: !8)
!185 = !{i64 4999853446863089573}
!186 = !DILocation(line: 0, scope: !182)
!187 = !DILocation(line: 101, column: 63, scope: !182, atomGroup: 1, atomRank: 2)
!188 = !DILocation(line: 101, column: 54, scope: !182, atomGroup: 1, atomRank: 1)
!189 = distinct !DISubprogram(name: "asm_increment", scope: !14, file: !14, line: 91, type: !23, scopeLine: 91, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !190, keyInstructions: true)
!190 = !{!191, !192}
!191 = !DILocalVariable(name: "a", arg: 1, scope: !189, file: !14, line: 91, type: !8)
!192 = !DILocalVariable(name: "r", scope: !189, file: !14, line: 92, type: !8)
!193 = !{i64 -6545908829158019977}
!194 = !DILocation(line: 0, scope: !189)
!195 = !DILocation(line: 93, column: 5, scope: !189, atomGroup: 1, atomRank: 1)
!196 = !{i64 2497}
!197 = !DILocation(line: 94, column: 5, scope: !189, atomGroup: 4, atomRank: 1)
!198 = distinct !DISubprogram(name: "sum_va", scope: !14, file: !14, line: 23, type: !199, scopeLine: 23, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !201, keyInstructions: true)
!199 = !DISubroutineType(types: !200)
!200 = !{!8, !8, null}
!201 = !{!202, !203, !216, !217}
!202 = !DILocalVariable(name: "n", arg: 1, scope: !198, file: !14, line: 23, type: !8)
!203 = !DILocalVariable(name: "ap", scope: !198, file: !14, line: 24, type: !204)
!204 = !DIDerivedType(tag: DW_TAG_typedef, name: "va_list", file: !14, line: 7, baseType: !205)
!205 = !DIDerivedType(tag: DW_TAG_typedef, name: "__builtin_va_list", file: !14, baseType: !206)
!206 = !DICompositeType(tag: DW_TAG_array_type, baseType: !207, size: 192, elements: !214)
!207 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "__va_list_tag", size: 192, elements: !208)
!208 = !{!209, !211, !212, !213}
!209 = !DIDerivedType(tag: DW_TAG_member, name: "gp_offset", scope: !207, file: !14, line: 24, baseType: !210, size: 32)
!210 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!211 = !DIDerivedType(tag: DW_TAG_member, name: "fp_offset", scope: !207, file: !14, line: 24, baseType: !210, size: 32, offset: 32)
!212 = !DIDerivedType(tag: DW_TAG_member, name: "overflow_arg_area", scope: !207, file: !14, line: 24, baseType: !10, size: 64, offset: 64)
!213 = !DIDerivedType(tag: DW_TAG_member, name: "reg_save_area", scope: !207, file: !14, line: 24, baseType: !10, size: 64, offset: 128)
!214 = !{!215}
!215 = !DISubrange(count: 1)
!216 = !DILocalVariable(name: "s", scope: !198, file: !14, line: 26, type: !8)
!217 = !DILocalVariable(name: "i", scope: !218, file: !14, line: 27, type: !8)
!218 = distinct !DILexicalBlock(scope: !198, file: !14, line: 27, column: 5)
!219 = !{i64 -2136316013513105041}
!220 = distinct !DIAssignID()
!221 = !DILocation(line: 0, scope: !198)
!222 = !DILocation(line: 24, column: 5, scope: !198)
!223 = !DILocation(line: 25, column: 5, scope: !198)
!224 = !DILocation(line: 0, scope: !218)
!225 = !DILocation(line: 27, column: 23, scope: !226, atomGroup: 10, atomRank: 1)
!226 = distinct !DILexicalBlock(scope: !218, file: !14, line: 27, column: 5)
!227 = !DILocation(line: 27, column: 5, scope: !218, atomGroup: 11, atomRank: 1)
!228 = !DILocation(line: 29, column: 5, scope: !198)
!229 = !DILocation(line: 31, column: 1, scope: !198)
!230 = !DILocation(line: 30, column: 5, scope: !198, atomGroup: 9, atomRank: 1)
!231 = !DILocation(line: 28, column: 14, scope: !226)
!232 = distinct !DIAssignID()
!233 = distinct !DIAssignID()
!234 = !{!170, !170, i64 0}
!235 = !DILocation(line: 28, column: 11, scope: !226, atomGroup: 5, atomRank: 2)
!236 = !DILocation(line: 27, column: 28, scope: !226, atomGroup: 6, atomRank: 2)
!237 = !DILocation(line: 27, column: 23, scope: !226, atomGroup: 3, atomRank: 1)
!238 = !DILocation(line: 27, column: 5, scope: !218, atomGroup: 4, atomRank: 1)
!239 = distinct !{!239, !240, !241, !242, !243}
!240 = !DILocation(line: 27, column: 5, scope: !218)
!241 = !DILocation(line: 28, column: 38, scope: !218)
!242 = !{!"llvm.loop.mustprogress"}
!243 = !{!"llvm.loop.unroll.disable"}
!244 = distinct !DISubprogram(name: "mix", scope: !14, file: !14, line: 33, type: !245, scopeLine: 33, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !251, keyInstructions: true)
!245 = !DISubroutineType(types: !246)
!246 = !{!247, !247, !247}
!247 = !DIDerivedType(tag: DW_TAG_typedef, name: "v4f", file: !14, line: 8, baseType: !248)
!248 = !DICompositeType(tag: DW_TAG_array_type, baseType: !6, size: 128, flags: DIFlagVector, elements: !249)
!249 = !{!250}
!250 = !DISubrange(count: 4)
!251 = !{!252, !253}
!252 = !DILocalVariable(name: "a", arg: 1, scope: !244, file: !14, line: 33, type: !247)
!253 = !DILocalVariable(name: "b", arg: 2, scope: !244, file: !14, line: 33, type: !247)
!254 = !{i64 3726853560884672730}
!255 = !DILocation(line: 0, scope: !244)
!256 = !DILocation(line: 34, column: 12, scope: !244)
!257 = !DILocation(line: 34, column: 56, scope: !244)
!258 = !DILocation(line: 34, column: 54, scope: !244, atomGroup: 1, atomRank: 2)
!259 = !DILocation(line: 34, column: 5, scope: !244, atomGroup: 1, atomRank: 1)
!260 = distinct !DISubprogram(name: "dispatch", scope: !14, file: !14, line: 37, type: !261, scopeLine: 37, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !263, keyInstructions: true)
!261 = !DISubroutineType(types: !262)
!262 = !{!8, !8, !8, !8}
!263 = !{!264, !265, !266}
!264 = !DILocalVariable(name: "op", arg: 1, scope: !260, file: !14, line: 37, type: !8)
!265 = !DILocalVariable(name: "a", arg: 2, scope: !260, file: !14, line: 37, type: !8)
!266 = !DILocalVariable(name: "b", arg: 3, scope: !260, file: !14, line: 37, type: !8)
!267 = !{i64 -7762558725055652451}
!268 = !DILocation(line: 0, scope: !260)
!269 = !DILocation(line: 38, column: 5, scope: !260, atomGroup: 1, atomRank: 1)
!270 = !DILocation(line: 40, column: 18, scope: !271, atomGroup: 2, atomRank: 2)
!271 = distinct !DILexicalBlock(scope: !260, file: !14, line: 38, column: 17)
!272 = !DILocation(line: 40, column: 9, scope: !271, atomGroup: 2, atomRank: 1)
!273 = !DILocation(line: 42, column: 18, scope: !271, atomGroup: 3, atomRank: 2)
!274 = !DILocation(line: 42, column: 9, scope: !271, atomGroup: 3, atomRank: 1)
!275 = !DILocation(line: 44, column: 18, scope: !271, atomGroup: 4, atomRank: 2)
!276 = !DILocation(line: 44, column: 9, scope: !271, atomGroup: 4, atomRank: 1)
!277 = !DILocation(line: 46, column: 16, scope: !271, atomGroup: 6, atomRank: 2)
!278 = !DILocation(line: 46, column: 16, scope: !271, atomGroup: 6, atomRank: 1)
!279 = !DILocation(line: 46, column: 22, scope: !271)
!280 = !DILocation(line: 46, column: 16, scope: !271)
!281 = !DILocation(line: 48, column: 24, scope: !271)
!282 = !DILocation(line: 48, column: 18, scope: !271, atomGroup: 7, atomRank: 2)
!283 = !DILocation(line: 48, column: 9, scope: !271, atomGroup: 7, atomRank: 1)
!284 = !DILocation(line: 0, scope: !271)
!285 = !DILocation(line: 52, column: 1, scope: !260, atomGroup: 9, atomRank: 1)
!286 = !{i64 -674704507510378150}
!287 = !DILocation(line: 0, scope: !47)
!288 = !DILocation(line: 56, column: 20, scope: !47)
!289 = !DILocation(line: 56, column: 11, scope: !47)
!290 = !{!291, !291, i64 0}
!291 = !{!"any pointer", !171, i64 0}
!292 = !DILocation(line: 59, column: 1, scope: !47)
!293 = !DILocation(line: 60, column: 5, scope: !47, atomGroup: 3, atomRank: 1)
!294 = !DILocation(line: 61, column: 1, scope: !47)
!295 = !DILocation(line: 62, column: 5, scope: !47, atomGroup: 4, atomRank: 1)
!296 = !DILocation(line: 63, column: 1, scope: !47, atomGroup: 5, atomRank: 1)
!297 = distinct !DISubprogram(name: "atomics", scope: !14, file: !14, line: 65, type: !298, scopeLine: 65, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !300, keyInstructions: true)
!298 = !DISubroutineType(types: !299)
!299 = !{!8, !15}
!300 = !{!301, !302, !303}
!301 = !DILocalVariable(name: "p", arg: 1, scope: !297, file: !14, line: 65, type: !15)
!302 = !DILocalVariable(name: "old", scope: !297, file: !14, line: 66, type: !8)
!303 = !DILocalVariable(name: "expected", scope: !297, file: !14, line: 67, type: !8)
!304 = !{i64 -2188192330089480378}
!305 = !DILocation(line: 0, scope: !297)
!306 = !DILocation(line: 66, column: 15, scope: !297, atomGroup: 2, atomRank: 2)
!307 = !DILocation(line: 68, column: 5, scope: !297)
!308 = !DILocation(line: 70, column: 5, scope: !297)
!309 = !DILocation(line: 71, column: 25, scope: !297, atomGroup: 6, atomRank: 2)
!310 = !DILocation(line: 71, column: 62, scope: !297, atomGroup: 5, atomRank: 2)
!311 = !DILocation(line: 71, column: 5, scope: !297, atomGroup: 5, atomRank: 1)
!312 = !DILocation(line: 73, column: 26, scope: !297)
!313 = !DILocation(line: 73, column: 29, scope: !297, atomGroup: 7, atomRank: 2)
!314 = !DILocation(line: 73, column: 5, scope: !297, atomGroup: 7, atomRank: 1)
!315 = distinct !DISubprogram(name: "convert", scope: !14, file: !14, line: 76, type: !316, scopeLine: 76, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !319, keyInstructions: true)
!316 = !DISubroutineType(types: !317)
!317 = !{!5, !318, !6, !9}
!318 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!319 = !{!320, !321, !322}
!320 = !DILocalVariable(name: "x", arg: 1, scope: !315, file: !14, line: 76, type: !318)
!321 = !DILocalVariable(name: "f", arg: 2, scope: !315, file: !14, line: 76, type: !6)
!322 = !DILocalVariable(name: "c", arg: 3, scope: !315, file: !14, line: 76, type: !9)
!323 = !{i64 3802914799201949233}
!324 = !DILocation(line: 0, scope: !315)
!325 = !DILocation(line: 77, column: 12, scope: !315)
!326 = !DILocation(line: 77, column: 24, scope: !315)
!327 = !DILocation(line: 77, column: 22, scope: !315)
!328 = !DILocation(line: 77, column: 28, scope: !315)
!329 = !DILocation(line: 77, column: 26, scope: !315)
!330 = !DILocation(line: 77, column: 47, scope: !315)
!331 = !DILocation(line: 77, column: 40, scope: !315)
!332 = !DILocation(line: 77, column: 38, scope: !315, atomGroup: 1, atomRank: 2)
!333 = !DILocation(line: 77, column: 5, scope: !315, atomGroup: 1, atomRank: 1)
!334 = distinct !DISubprogram(name: "make_pair", scope: !14, file: !14, line: 80, type: !335, scopeLine: 80, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !341, keyInstructions: true)
!335 = !DISubroutineType(types: !336)
!336 = !{!337, !8, !318}
!337 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "pair", file: !14, line: 18, size: 128, elements: !338)
!338 = !{!339, !340}
!339 = !DIDerivedType(tag: DW_TAG_member, name: "a", scope: !337, file: !14, line: 19, baseType: !8, size: 32)
!340 = !DIDerivedType(tag: DW_TAG_member, name: "b", scope: !337, file: !14, line: 20, baseType: !318, size: 64, offset: 64)
!341 = !{!342, !343, !344}
!342 = !DILocalVariable(name: "a", arg: 1, scope: !334, file: !14, line: 80, type: !8)
!343 = !DILocalVariable(name: "b", arg: 2, scope: !334, file: !14, line: 80, type: !318)
!344 = !DILocalVariable(name: "p", scope: !334, file: !14, line: 81, type: !337)
!345 = !{i64 1248870633037018039}
!346 = !DILocation(line: 0, scope: !334)
!347 = !DILocation(line: 81, column: 27, scope: !334, atomGroup: 1, atomRank: 2)
!348 = !DILocation(line: 82, column: 5, scope: !334, atomGroup: 2, atomRank: 2)
!349 = !DILocation(line: 82, column: 5, scope: !334, atomGroup: 2, atomRank: 1)
!350 = distinct !DISubprogram(name: "minimum", scope: !14, file: !14, line: 85, type: !351, scopeLine: 85, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !353, keyInstructions: true)
!351 = !DISubroutineType(types: !352)
!352 = !{!8, !8, !8}
!353 = !{!354, !355}
!354 = !DILocalVariable(name: "a", arg: 1, scope: !350, file: !14, line: 85, type: !8)
!355 = !DILocalVariable(name: "b", arg: 2, scope: !350, file: !14, line: 85, type: !8)
!356 = !{i64 -618017291214027805}
!357 = !DILocation(line: 0, scope: !350)
!358 = !DILocation(line: 85, column: 62, scope: !350, atomGroup: 2, atomRank: 1)
!359 = !DILocation(line: 85, column: 55, scope: !350, atomGroup: 1, atomRank: 1)
!360 = distinct !DISubprogram(name: "bits", scope: !14, file: !14, line: 87, type: !361, scopeLine: 87, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !363, keyInstructions: true)
!361 = !DISubroutineType(types: !362)
!362 = !{!210, !210}
!363 = !{!364}
!364 = !DILocalVariable(name: "x", arg: 1, scope: !360, file: !14, line: 87, type: !210)
!365 = !{i64 5912776693900001740}
!366 = !DILocation(line: 0, scope: !360)
!367 = !DILocation(line: 88, column: 12, scope: !360)
!368 = !DILocation(line: 88, column: 52, scope: !360)
!369 = !DILocation(line: 88, column: 36, scope: !360)
!370 = !DILocation(line: 88, column: 34, scope: !360, atomGroup: 1, atomRank: 2)
!371 = !DILocation(line: 88, column: 5, scope: !360, atomGroup: 1, atomRank: 1)
!372 = distinct !DISubprogram(name: "negate", scope: !14, file: !14, line: 97, type: !373, scopeLine: 97, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !375, keyInstructions: true)
!373 = !DISubroutineType(types: !374)
!374 = !{!6, !6}
!375 = !{!376}
!376 = !DILocalVariable(name: "x", arg: 1, scope: !372, file: !14, line: 97, type: !6)
!377 = !{i64 -4076287070191087315}
!378 = !DILocation(line: 0, scope: !372)
!379 = !DILocation(line: 97, column: 58, scope: !372, atomGroup: 1, atomRank: 2)
!380 = !DILocation(line: 97, column: 51, scope: !372, atomGroup: 1, atomRank: 1)
!381 = distinct !DISubprogram(name: "weak_function", scope: !14, file: !14, line: 99, type: !84, scopeLine: 99, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, keyInstructions: true)
!382 = !{i64 3605216326506308165}
!383 = !DILocation(line: 99, column: 49, scope: !381, atomGroup: 1, atomRank: 1)
!384 = distinct !DISubprogram(name: "alias_target", scope: !14, file: !14, line: 103, type: !84, scopeLine: 103, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, keyInstructions: true)
!385 = !{i64 3459219637947183356}
!386 = !DILocation(line: 103, column: 33, scope: !384)
!387 = !DILocation(line: 103, column: 45, scope: !384)
!388 = !DILocation(line: 103, column: 43, scope: !384, atomGroup: 1, atomRank: 2)
!389 = !DILocation(line: 103, column: 26, scope: !384, atomGroup: 1, atomRank: 1)
!390 = distinct !DISubprogram(name: "kinds_main", scope: !14, file: !14, line: 112, type: !23, scopeLine: 112, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !391, keyInstructions: true)
!391 = !{!392, !393, !394, !395, !396}
!392 = !DILocalVariable(name: "argc", arg: 1, scope: !390, file: !14, line: 112, type: !8)
!393 = !DILocalVariable(name: "a", scope: !390, file: !14, line: 113, type: !247)
!394 = !DILocalVariable(name: "m", scope: !390, file: !14, line: 114, type: !247)
!395 = !DILocalVariable(name: "p", scope: !390, file: !14, line: 115, type: !337)
!396 = !DILocalVariable(name: "total", scope: !390, file: !14, line: 116, type: !8)
!397 = !{i64 -4924455692130967663}
!398 = !DILocation(line: 0, scope: !390)
!399 = !DILocation(line: 114, column: 13, scope: !390, atomGroup: 2, atomRank: 2)
!400 = !DILocation(line: 115, column: 37, scope: !390)
!401 = !DILocation(line: 115, column: 21, scope: !390)
!402 = !DILocation(line: 115, column: 21, scope: !390, atomGroup: 3, atomRank: 2)
!403 = !DILocation(line: 116, column: 17, scope: !390)
!404 = !DILocation(line: 116, column: 41, scope: !390)
!405 = !DILocation(line: 117, column: 17, scope: !390)
!406 = !DILocation(line: 117, column: 61, scope: !390)
!407 = !DILocation(line: 117, column: 43, scope: !390)
!408 = !DILocation(line: 117, column: 34, scope: !390)
!409 = !DILocation(line: 118, column: 36, scope: !390)
!410 = !DILocation(line: 118, column: 42, scope: !390)
!411 = !DILocation(line: 118, column: 22, scope: !390)
!412 = !DILocation(line: 118, column: 17, scope: !390)
!413 = !DILocation(line: 119, column: 17, scope: !390)
!414 = !DILocation(line: 119, column: 28, scope: !390)
!415 = !DILocation(line: 119, column: 52, scope: !390)
!416 = !DILocation(line: 120, column: 29, scope: !390)
!417 = !DILocation(line: 120, column: 22, scope: !390)
!418 = !DILocation(line: 120, column: 17, scope: !390)
!419 = !DILocation(line: 120, column: 44, scope: !390)
!420 = !DILocation(line: 103, column: 33, scope: !384, inlinedAt: !421)
!421 = distinct !DILocation(line: 120, column: 62, scope: !390)
!422 = !DILocation(line: 103, column: 45, scope: !384, inlinedAt: !421)
!423 = !DILocation(line: 121, column: 52, scope: !390)
!424 = !DILocation(line: 121, column: 36, scope: !390)
!425 = !DILocation(line: 122, column: 17, scope: !390)
!426 = !DILocation(line: 122, column: 34, scope: !390)
!427 = !DILocation(line: 122, column: 49, scope: !390)
!428 = !{!429, !429, i64 0}
!429 = !{!"p1 int", !291, i64 0}
!430 = !DILocation(line: 122, column: 48, scope: !390)
!431 = !DILocation(line: 122, column: 66, scope: !390)
!432 = !DILocation(line: 123, column: 30, scope: !390)
!433 = !DILocation(line: 123, column: 17, scope: !390)
!434 = !{!171, !171, i64 0}
!435 = !DILocation(line: 116, column: 39, scope: !390)
!436 = !DILocation(line: 116, column: 62, scope: !390)
!437 = !DILocation(line: 117, column: 32, scope: !390)
!438 = !DILocation(line: 117, column: 67, scope: !390)
!439 = !DILocation(line: 118, column: 63, scope: !390)
!440 = !DILocation(line: 118, column: 69, scope: !390)
!441 = !DILocation(line: 119, column: 26, scope: !390)
!442 = !DILocation(line: 119, column: 45, scope: !390)
!443 = !DILocation(line: 119, column: 63, scope: !390)
!444 = !DILocation(line: 120, column: 42, scope: !390)
!445 = !DILocation(line: 103, column: 43, scope: !384, inlinedAt: !421, atomGroup: 1, atomRank: 2)
!446 = !DILocation(line: 120, column: 60, scope: !390)
!447 = !DILocation(line: 120, column: 79, scope: !390)
!448 = !DILocation(line: 121, column: 34, scope: !390)
!449 = !DILocation(line: 121, column: 63, scope: !390)
!450 = !DILocation(line: 122, column: 32, scope: !390)
!451 = !DILocation(line: 122, column: 46, scope: !390)
!452 = !DILocation(line: 122, column: 64, scope: !390)
!453 = !DILocation(line: 122, column: 77, scope: !390, atomGroup: 4, atomRank: 2)
!454 = !DILocation(line: 124, column: 5, scope: !390, atomGroup: 6, atomRank: 1)
!455 = distinct !DISubprogram(name: "resolve", scope: !14, file: !14, line: 107, type: !456, scopeLine: 107, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !2, keyInstructions: true)
!456 = !DISubroutineType(types: !457)
!457 = !{!10}
!458 = !{i64 4747209146968025882}
!459 = !DILocation(line: 107, column: 30, scope: !455, atomGroup: 1, atomRank: 1)
!460 = distinct !DISubprogram(name: "implementation", scope: !14, file: !14, line: 106, type: !84, scopeLine: 106, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !2, keyInstructions: true)
!461 = !{i64 8094302085390271833}
!462 = !DILocation(line: 106, column: 35, scope: !460, atomGroup: 1, atomRank: 1)
!463 = distinct !DISubprogram(linkageName: "_GLOBAL__sub_I_shapes.cpp", scope: !68, file: !68, type: !464, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !64)
!464 = !DISubroutineType(types: !465)
!465 = !{}
!466 = !{i64 -553046613961216038}
!467 = !DILocation(line: 0, scope: !463)
!468 = distinct !DISubprogram(name: "__cxx_global_var_init", scope: !68, file: !68, type: !469, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !64)
!469 = !DISubroutineType(types: !470)
!470 = !{null}
!471 = !{i64 3635755676549593700}
!472 = !DILocation(line: 57, column: 15, scope: !468)
!473 = !DILocation(line: 0, scope: !468)
!474 = !DILocation(line: 57, column: 20, scope: !468)
!475 = distinct !DISubprogram(name: "Circle", linkageName: "_ZN6CircleC2Ed", scope: !76, file: !68, line: 25, type: !101, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !100, retainedNodes: !465)
!476 = !{i64 -2225097645209736307}
!477 = !DILocalVariable(name: "this", arg: 1, scope: !475, type: !478, flags: DIFlagArtificial | DIFlagObjectPointer)
!478 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !76, size: 64)
!479 = !DILocation(line: 0, scope: !475)
!480 = !DILocalVariable(name: "r", arg: 2, scope: !475, file: !68, line: 25, type: !5)
!481 = !DILocation(line: 25, column: 28, scope: !475)
!482 = !DILocation(line: 25, column: 14, scope: !475)
!483 = !DILocation(line: 25, column: 43, scope: !475)
!484 = !DILocation(line: 25, column: 33, scope: !475)
!485 = !DILocation(line: 25, column: 40, scope: !475)
!486 = !DILocation(line: 25, column: 44, scope: !475)
!487 = distinct !DISubprogram(name: "~Circle", linkageName: "_ZN6CircleD2Ev", scope: !76, file: !68, line: 23, type: !488, scopeLine: 23, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !490, retainedNodes: !465)
!488 = !DISubroutineType(types: !489)
!489 = !{null, !103}
!490 = !DISubprogram(name: "~Circle", linkageName: "_ZN6CircleD4Ev", scope: !76, type: !488, containingType: !76, virtualIndex: 0, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagVirtual)
!491 = !{i64 -5830101287620097561}
!492 = !DILocalVariable(name: "this", arg: 1, scope: !487, type: !478, flags: DIFlagArtificial | DIFlagObjectPointer)
!493 = !DILocation(line: 0, scope: !487)
!494 = !DILocation(line: 23, column: 8, scope: !495)
!495 = distinct !DILexicalBlock(scope: !487, file: !68, line: 23, column: 8)
!496 = !DILocation(line: 23, column: 8, scope: !487)
!497 = distinct !DISubprogram(name: "~Shape", linkageName: "_ZN5ShapeD2Ev", scope: !79, file: !68, line: 7, type: !87, scopeLine: 7, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !86, retainedNodes: !465)
!498 = !{i64 5609283783287281456}
!499 = !DILocalVariable(name: "this", arg: 1, scope: !497, type: !500, flags: DIFlagArtificial | DIFlagObjectPointer)
!500 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !79, size: 64)
!501 = !DILocation(line: 0, scope: !497)
!502 = !DILocation(line: 7, column: 23, scope: !497)
!503 = distinct !DISubprogram(name: "Shape", linkageName: "_ZN5ShapeC2Ev", scope: !79, file: !68, line: 6, type: !87, scopeLine: 6, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !504, retainedNodes: !465)
!504 = !DISubprogram(name: "Shape", linkageName: "_ZN5ShapeC4Ev", scope: !79, type: !87, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!505 = !{i64 -5750835827916445502}
!506 = !DILocalVariable(name: "this", arg: 1, scope: !503, type: !500, flags: DIFlagArtificial | DIFlagObjectPointer)
!507 = !DILocation(line: 0, scope: !503)
!508 = !DILocation(line: 6, column: 8, scope: !503)
!509 = distinct !DISubprogram(name: "~Circle", linkageName: "_ZN6CircleD0Ev", scope: !76, file: !68, line: 23, type: !488, scopeLine: 23, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !490, retainedNodes: !465)
!510 = !{i64 3230594953722729851}
!511 = !DILocalVariable(name: "this", arg: 1, scope: !509, type: !478, flags: DIFlagArtificial | DIFlagObjectPointer)
!512 = !DILocation(line: 0, scope: !509)
!513 = !DILocation(line: 23, column: 8, scope: !509)
!514 = distinct !DISubprogram(name: "area", linkageName: "_ZNK6Circle4areaEv", scope: !76, file: !68, line: 26, type: !105, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !104, retainedNodes: !465)
!515 = !{i64 -8751038400417737058}
!516 = !DILocalVariable(name: "this", arg: 1, scope: !514, type: !517, flags: DIFlagArtificial | DIFlagObjectPointer)
!517 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !108, size: 64)
!518 = !DILocation(line: 0, scope: !514)
!519 = !DILocation(line: 26, column: 53, scope: !514)
!520 = !DILocation(line: 26, column: 51, scope: !514)
!521 = !DILocation(line: 26, column: 62, scope: !514)
!522 = !DILocation(line: 26, column: 60, scope: !514)
!523 = !DILocation(line: 26, column: 36, scope: !514)
!524 = distinct !DISubprogram(name: "name", linkageName: "_ZNK5Shape4nameEv", scope: !79, file: !68, line: 9, type: !96, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !95, retainedNodes: !465)
!525 = !{i64 3326588500713022128}
!526 = !DILocalVariable(name: "this", arg: 1, scope: !524, type: !527, flags: DIFlagArtificial | DIFlagObjectPointer)
!527 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !94, size: 64)
!528 = !DILocation(line: 0, scope: !524)
!529 = !DILocation(line: 9, column: 40, scope: !524)
!530 = distinct !DISubprogram(name: "~Shape", linkageName: "_ZN5ShapeD0Ev", scope: !79, file: !68, line: 7, type: !87, scopeLine: 7, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !86, retainedNodes: !465)
!531 = !{i64 -674356475541278105}
!532 = !DILocalVariable(name: "this", arg: 1, scope: !530, type: !500, flags: DIFlagArtificial | DIFlagObjectPointer)
!533 = !DILocation(line: 0, scope: !530)
!534 = !DILocation(line: 7, column: 22, scope: !530)
!535 = distinct !DISubprogram(name: "may_throw", linkageName: "_Z9may_throwi", scope: !68, file: !68, line: 39, type: !536, scopeLine: 39, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, retainedNodes: !465)
!536 = !DISubroutineType(types: !537)
!537 = !{null, !8}
!538 = !{i64 6192228050468492085}
!539 = !DILocalVariable(name: "x", arg: 1, scope: !535, file: !68, line: 39, type: !8)
!540 = !DILocation(line: 39, column: 46, scope: !535)
!541 = !DILocation(line: 40, column: 9, scope: !542)
!542 = distinct !DILexicalBlock(scope: !535, file: !68, line: 40, column: 9)
!543 = !DILocation(line: 40, column: 11, scope: !542)
!544 = !DILocation(line: 41, column: 9, scope: !542)
!545 = !DILocation(line: 41, column: 22, scope: !542)
!546 = !DILocation(line: 41, column: 23, scope: !542)
!547 = !DILocation(line: 42, column: 5, scope: !535)
!548 = !DILocation(line: 43, column: 1, scope: !535)
!549 = distinct !DISubprogram(name: "guarded", linkageName: "_Z7guardedi", scope: !68, file: !68, line: 45, type: !23, scopeLine: 45, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, retainedNodes: !465)
!550 = !{i64 4783933270466674507}
!551 = !DILocalVariable(name: "x", arg: 1, scope: !549, file: !68, line: 45, type: !8)
!552 = !DILocation(line: 45, column: 17, scope: !549)
!553 = !DILocalVariable(name: "s", scope: !554, file: !68, line: 47, type: !112)
!554 = distinct !DILexicalBlock(scope: !549, file: !68, line: 46, column: 9)
!555 = !DILocation(line: 47, column: 16, scope: !554)
!556 = !DILocation(line: 47, column: 18, scope: !554)
!557 = !DILocation(line: 48, column: 19, scope: !554)
!558 = !DILocation(line: 48, column: 9, scope: !554)
!559 = !DILocation(line: 49, column: 35, scope: !554)
!560 = !DILocation(line: 49, column: 33, scope: !554)
!561 = !DILocation(line: 49, column: 9, scope: !554)
!562 = !DILocation(line: 50, column: 5, scope: !549)
!563 = !DILocation(line: 55, column: 1, scope: !554)
!564 = !DILocation(line: 50, column: 5, scope: !554)
!565 = !DILocalVariable(name: "f", scope: !549, file: !68, line: 50, type: !566)
!566 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !567, size: 64)
!567 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !67)
!568 = !DILocation(line: 50, column: 29, scope: !549)
!569 = !DILocation(line: 50, column: 32, scope: !549)
!570 = !DILocation(line: 51, column: 17, scope: !571)
!571 = distinct !DILexicalBlock(scope: !549, file: !68, line: 50, column: 32)
!572 = !{i64 4}
!573 = !DILocation(line: 51, column: 19, scope: !571)
!574 = !DILocation(line: 51, column: 16, scope: !571)
!575 = !DILocation(line: 51, column: 9, scope: !571)
!576 = !DILocation(line: 52, column: 5, scope: !571)
!577 = !DILocation(line: 52, column: 19, scope: !549)
!578 = !DILocation(line: 53, column: 9, scope: !579)
!579 = distinct !DILexicalBlock(scope: !549, file: !68, line: 52, column: 19)
!580 = !DILocation(line: 54, column: 5, scope: !579)
!581 = !DILocation(line: 55, column: 1, scope: !549)
!582 = distinct !DISubprogram(name: "Square", linkageName: "_ZN6SquareC2Ed", scope: !112, file: !68, line: 14, type: !118, scopeLine: 14, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !117, retainedNodes: !465)
!583 = !{i64 -9119052277574734073}
!584 = !DILocalVariable(name: "this", arg: 1, scope: !582, type: !585, flags: DIFlagArtificial | DIFlagObjectPointer)
!585 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !112, size: 64)
!586 = !DILocation(line: 0, scope: !582)
!587 = !DILocalVariable(name: "s", arg: 2, scope: !582, file: !68, line: 14, type: !5)
!588 = !DILocation(line: 14, column: 28, scope: !582)
!589 = !DILocation(line: 14, column: 14, scope: !582)
!590 = !DILocation(line: 14, column: 41, scope: !582)
!591 = !DILocation(line: 14, column: 33, scope: !582)
!592 = !DILocation(line: 14, column: 38, scope: !582)
!593 = !DILocation(line: 14, column: 42, scope: !582)
!594 = distinct !DISubprogram(name: "area", linkageName: "_ZNK6Square4areaEv", scope: !112, file: !68, line: 16, type: !125, scopeLine: 16, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !124, retainedNodes: !465)
!595 = !{i64 7014508796729726099}
!596 = !DILocalVariable(name: "this", arg: 1, scope: !594, type: !597, flags: DIFlagArtificial | DIFlagObjectPointer)
!597 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !128, size: 64)
!598 = !DILocation(line: 0, scope: !594)
!599 = !DILocation(line: 16, column: 43, scope: !594)
!600 = !DILocation(line: 16, column: 50, scope: !594)
!601 = !DILocation(line: 16, column: 48, scope: !594)
!602 = !DILocation(line: 16, column: 36, scope: !594)
!603 = distinct !DISubprogram(name: "~Square", linkageName: "_ZN6SquareD2Ev", scope: !112, file: !68, line: 15, type: !122, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !121, retainedNodes: !465)
!604 = !{i64 -3256778987137161987}
!605 = !DILocalVariable(name: "this", arg: 1, scope: !603, type: !585, flags: DIFlagArtificial | DIFlagObjectPointer)
!606 = !DILocation(line: 0, scope: !603)
!607 = !DILocation(line: 15, column: 24, scope: !603)
!608 = !DILocation(line: 15, column: 26, scope: !609)
!609 = distinct !DILexicalBlock(scope: !603, file: !68, line: 15, column: 24)
!610 = !DILocation(line: 15, column: 39, scope: !609)
!611 = !DILocation(line: 15, column: 39, scope: !603)
!612 = distinct !DISubprogram(name: "~Square", linkageName: "_ZN6SquareD0Ev", scope: !112, file: !68, line: 15, type: !122, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !121, retainedNodes: !465)
!613 = !{i64 -5266917355901059423}
!614 = !DILocalVariable(name: "this", arg: 1, scope: !612, type: !585, flags: DIFlagArtificial | DIFlagObjectPointer)
!615 = !DILocation(line: 0, scope: !612)
!616 = !DILocation(line: 15, column: 24, scope: !612)
!617 = !DILocation(line: 15, column: 39, scope: !612)
!618 = distinct !DISubprogram(name: "name", linkageName: "_ZNK6Square4nameEv", scope: !112, file: !68, line: 17, type: !130, scopeLine: 17, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, declaration: !129, retainedNodes: !465)
!619 = !{i64 -8123672773947247665}
!620 = !DILocalVariable(name: "this", arg: 1, scope: !618, type: !597, flags: DIFlagArtificial | DIFlagObjectPointer)
!621 = !DILocation(line: 0, scope: !618)
!622 = !DILocation(line: 17, column: 41, scope: !618)
!623 = distinct !DISubprogram(name: "total", linkageName: "_Z5totalPP5Shapei", scope: !68, file: !68, line: 59, type: !624, scopeLine: 59, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, retainedNodes: !465)
!624 = !DISubroutineType(types: !625)
!625 = !{!5, !626, !8}
!626 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !500, size: 64)
!627 = !{i64 3015988663291917961}
!628 = !DILocalVariable(name: "shapes", arg: 1, scope: !623, file: !68, line: 59, type: !626)
!629 = !DILocation(line: 59, column: 22, scope: !623)
!630 = !DILocalVariable(name: "n", arg: 2, scope: !623, file: !68, line: 59, type: !8)
!631 = !DILocation(line: 59, column: 34, scope: !623)
!632 = !DILocalVariable(name: "t", scope: !623, file: !68, line: 60, type: !5)
!633 = !DILocation(line: 60, column: 12, scope: !623)
!634 = !DILocalVariable(name: "i", scope: !635, file: !68, line: 61, type: !8)
!635 = distinct !DILexicalBlock(scope: !623, file: !68, line: 61, column: 5)
!636 = !DILocation(line: 61, column: 14, scope: !635)
!637 = !DILocation(line: 61, column: 10, scope: !635)
!638 = !DILocation(line: 61, column: 21, scope: !639)
!639 = distinct !DILexicalBlock(scope: !635, file: !68, line: 61, column: 5)
!640 = !DILocation(line: 61, column: 25, scope: !639)
!641 = !DILocation(line: 61, column: 23, scope: !639)
!642 = !DILocation(line: 61, column: 5, scope: !635)
!643 = !DILocation(line: 62, column: 14, scope: !639)
!644 = !DILocation(line: 62, column: 21, scope: !639)
!645 = !DILocation(line: 62, column: 25, scope: !639)
!646 = !DILocation(line: 62, column: 11, scope: !639)
!647 = !DILocation(line: 62, column: 9, scope: !639)
!648 = !DILocation(line: 61, column: 28, scope: !639)
!649 = !DILocation(line: 61, column: 5, scope: !639)
!650 = distinct !{!650, !642, !651, !242}
!651 = !DILocation(line: 62, column: 30, scope: !635)
!652 = !DILocation(line: 63, column: 12, scope: !623)
!653 = !DILocation(line: 63, column: 5, scope: !623)
!654 = distinct !DISubprogram(name: "twice", linkageName: "_ZN6detail5twiceEi", scope: !655, file: !68, line: 67, type: !23, scopeLine: 67, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, retainedNodes: !465)
!655 = !DINamespace(name: "detail", scope: null)
!656 = !{i64 438889351050991893}
!657 = !DILocalVariable(name: "x", arg: 1, scope: !654, file: !68, line: 67, type: !8)
!658 = !DILocation(line: 67, column: 15, scope: !654)
!659 = !DILocation(line: 67, column: 27, scope: !654)
!660 = !DILocation(line: 67, column: 29, scope: !654)
!661 = !DILocation(line: 67, column: 20, scope: !654)
!662 = distinct !DISubprogram(name: "shapes_main", scope: !68, file: !68, line: 72, type: !23, scopeLine: 72, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, retainedNodes: !465)
!663 = !{i64 8450988916700221349}
!664 = !DILocalVariable(name: "argc", arg: 1, scope: !662, file: !68, line: 72, type: !8)
!665 = !DILocation(line: 72, column: 32, scope: !662)
!666 = !DILocalVariable(name: "sq", scope: !662, file: !68, line: 73, type: !112)
!667 = !DILocation(line: 73, column: 12, scope: !662)
!668 = !DILocation(line: 73, column: 15, scope: !662)
!669 = !DILocalVariable(name: "list", scope: !662, file: !68, line: 74, type: !670)
!670 = !DICompositeType(tag: DW_TAG_array_type, baseType: !500, size: 128, elements: !25)
!671 = !DILocation(line: 74, column: 12, scope: !662)
!672 = !DILocation(line: 74, column: 21, scope: !662)
!673 = !DILocation(line: 75, column: 49, scope: !662)
!674 = !DILocation(line: 75, column: 43, scope: !662)
!675 = !DILocation(line: 75, column: 12, scope: !662)
!676 = !DILocation(line: 76, column: 44, scope: !662)
!677 = !DILocation(line: 76, column: 29, scope: !662)
!678 = !DILocation(line: 75, column: 68, scope: !662)
!679 = !DILocation(line: 77, column: 18, scope: !662)
!680 = !DILocation(line: 77, column: 23, scope: !662)
!681 = !DILocation(line: 77, column: 12, scope: !662)
!682 = !DILocation(line: 77, column: 28, scope: !662)
!683 = !DILocation(line: 76, column: 57, scope: !662)
!684 = !DILocation(line: 77, column: 40, scope: !662)
!685 = !DILocation(line: 77, column: 37, scope: !662)
!686 = !DILocation(line: 77, column: 50, scope: !662)
!687 = !DILocation(line: 77, column: 36, scope: !662)
!688 = !DILocation(line: 77, column: 34, scope: !662)
!689 = !DILocation(line: 78, column: 1, scope: !662)
!690 = distinct !DISubprogram(name: "clamp_to<int>", linkageName: "_Z8clamp_toIiET_S0_S0_S0_", scope: !68, file: !68, line: 29, type: !261, scopeLine: 29, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, templateParams: !691, retainedNodes: !465)
!691 = !{!692}
!692 = !DITemplateTypeParameter(name: "T", type: !8)
!693 = !{i64 893892644759714000}
!694 = !DILocalVariable(name: "v", arg: 1, scope: !690, file: !68, line: 29, type: !8)
!695 = !DILocation(line: 29, column: 36, scope: !690)
!696 = !DILocalVariable(name: "lo", arg: 2, scope: !690, file: !68, line: 29, type: !8)
!697 = !DILocation(line: 29, column: 41, scope: !690)
!698 = !DILocalVariable(name: "hi", arg: 3, scope: !690, file: !68, line: 29, type: !8)
!699 = !DILocation(line: 29, column: 47, scope: !690)
!700 = !DILocation(line: 30, column: 12, scope: !690)
!701 = !DILocation(line: 30, column: 16, scope: !690)
!702 = !DILocation(line: 30, column: 14, scope: !690)
!703 = !DILocation(line: 30, column: 21, scope: !690)
!704 = !DILocation(line: 30, column: 27, scope: !690)
!705 = !DILocation(line: 30, column: 31, scope: !690)
!706 = !DILocation(line: 30, column: 29, scope: !690)
!707 = !DILocation(line: 30, column: 36, scope: !690)
!708 = !DILocation(line: 30, column: 41, scope: !690)
!709 = !DILocation(line: 30, column: 5, scope: !690)
!710 = distinct !DISubprogram(name: "clamp_to<long>", linkageName: "_Z8clamp_toIlET_S0_S0_S0_", scope: !68, file: !68, line: 29, type: !711, scopeLine: 29, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !64, templateParams: !713, retainedNodes: !465)
!711 = !DISubroutineType(types: !712)
!712 = !{!318, !318, !318, !318}
!713 = !{!714}
!714 = !DITemplateTypeParameter(name: "T", type: !318)
!715 = !{i64 -6274255554498190715}
!716 = !DILocalVariable(name: "v", arg: 1, scope: !710, file: !68, line: 29, type: !318)
!717 = !DILocation(line: 29, column: 36, scope: !710)
!718 = !DILocalVariable(name: "lo", arg: 2, scope: !710, file: !68, line: 29, type: !318)
!719 = !DILocation(line: 29, column: 41, scope: !710)
!720 = !DILocalVariable(name: "hi", arg: 3, scope: !710, file: !68, line: 29, type: !318)
!721 = !DILocation(line: 29, column: 47, scope: !710)
!722 = !DILocation(line: 30, column: 12, scope: !710)
!723 = !DILocation(line: 30, column: 16, scope: !710)
!724 = !DILocation(line: 30, column: 14, scope: !710)
!725 = !DILocation(line: 30, column: 21, scope: !710)
!726 = !DILocation(line: 30, column: 27, scope: !710)
!727 = !DILocation(line: 30, column: 31, scope: !710)
!728 = !DILocation(line: 30, column: 29, scope: !710)
!729 = !DILocation(line: 30, column: 36, scope: !710)
!730 = !DILocation(line: 30, column: 41, scope: !710)
!731 = !DILocation(line: 30, column: 5, scope: !710)

^0 = module: (path: "linked.bc", hash: (878705802, 1808261577, 3056927288, 3840276619, 730460695))
^1 = gv: (name: "llvm.smin.i32") ; guid = 47936390007264708
^2 = gv: (name: "_ZTS7Failure", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1)))) ; guid = 284248576444368778
^3 = gv: (name: "_ZN6detail5twiceEi", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 5, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 438889351050991893
^4 = gv: (name: "_Z8clamp_toIiET_S0_S0_S0_", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 24, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 893892644759714000
^5 = gv: (name: "llvm.va_start.p0") ; guid = 1116014281982105379
^6 = gv: (name: "__gxx_personality_v0") ; guid = 1233668236132380018
^7 = gv: (name: "make_pair", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 1248870633037018039
^8 = gv: (name: "__cxa_atexit") ; guid = 1728571239102037110
^9 = gv: (name: "_ZdlPvm") ; guid = 2054777859222858863
^10 = gv: (name: "_ZTV6Circle", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^79, ^60, ^16, ^44, ^17)))) ; guid = 2121872793755164183
^11 = gv: (name: ".str.1", summaries: (variable: (module: ^0, flags: (linkage: private, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 2178438265338974628
^12 = gv: (name: "llvm.global_ctors", summaries: (variable: (module: ^0, flags: (linkage: appending, visibility: default, notEligibleToImport: 1, live: 1, dsoLocal: 0, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 0), refs: (^86)))) ; guid = 2412314959268824392
^13 = gv: (name: "__cxa_begin_catch") ; guid = 2822380080272388849
^14 = gv: (name: "_Z5totalPP5Shapei", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 32, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0)))) ; guid = 3015988663291917961
^15 = gv: (name: "_ZL4unit", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 3022706188840299914
^16 = gv: (name: "_ZN6CircleD0Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 6, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^60), (callee: ^9))))) ; guid = 3230594953722729851
^17 = gv: (name: "_ZNK5Shape4nameEv", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^23)))) ; guid = 3326588500713022128
^18 = gv: (name: "alias_target", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^27, tail: 1))))) ; guid = 3459219637947183356
^19 = gv: (name: "weak_function", summaries: (function: (module: ^0, flags: (linkage: weak, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 3605216326506308165
^20 = gv: (name: "__cxx_global_var_init", summaries: (function: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 1, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 3, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^76), (callee: ^8)), refs: (^15, ^60, ^87)))) ; guid = 3635755676549593700
^21 = gv: (name: "mix", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 3726853560884672730
^22 = gv: (name: "convert", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 9, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 3802914799201949233
^23 = gv: (name: ".str", summaries: (variable: (module: ^0, flags: (linkage: private, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 4019575412747641343
^24 = gv: (name: "llvm.lifetime.start.p0") ; guid = 4736283418132453162
^25 = gv: (name: "resolve", summaries: (function: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 1, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^37)))) ; guid = 4747209146968025882
^26 = gv: (name: "_Z7guardedi", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 54, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^42), (callee: ^32), (callee: ^35), (callee: ^71), (callee: ^13), (callee: ^46)), refs: (^6, ^81)))) ; guid = 4783933270466674507
^27 = gv: (name: "helper", summaries: (function: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 2, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 4999853446863089573
^28 = gv: (name: "llvm.va_end.p0") ; guid = 5090975557526790353
^29 = gv: (name: "_ZN5ShapeD2Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 5609283783287281456
^30 = gv: (name: "bits", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 5, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 5912776693900001740
^31 = gv: (name: "llvm.trap") ; guid = 6116349651215144041
^32 = gv: (name: "_Z9may_throwi", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 15, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^73), (callee: ^54)), refs: (^81, ^59)))) ; guid = 6192228050468492085
^33 = gv: (name: "_ZL5table", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1), refs: (^26, ^3)))) ; guid = 6304038275714963678
^34 = gv: (name: "_ZTS6Square", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1)))) ; guid = 6480562933840436825
^35 = gv: (name: "_ZNK6Square4areaEv", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 9, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 7014508796729726099
^36 = gv: (name: "alias_function", summaries: (alias: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), aliasee: ^18))) ; guid = 7689840652111387103
^37 = gv: (name: "implementation", summaries: (function: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 1, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 8094302085390271833
^38 = gv: (name: "llvm.ctlz.i32") ; guid = 8421475089036034803
^39 = gv: (name: "shapes_main", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 50, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 1, hasUnknownCall: 1, mustBeUnreachable: 0), calls: ((callee: ^42), (callee: ^14), (callee: ^4), (callee: ^58), (callee: ^47), (callee: ^71)), refs: (^6, ^15, ^33)))) ; guid = 8450988916700221349
^40 = gv: (name: "in_section", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 8695581679798269916
^41 = gv: (name: "llvm.threadlocal.address.p0") ; guid = 8720525458955629832
^42 = gv: (name: "_ZN6SquareC2Ed", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 11, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^61)), refs: (^57)))) ; guid = 9327691796134817543
^43 = gv: (name: "llvm.eh.typeid.for.p0") ; guid = 9666263949719237654
^44 = gv: (name: "_ZNK6Circle4areaEv", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 10, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 9695705673291814558
^45 = gv: (name: "operations", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1), refs: (^27, ^55)))) ; guid = 9975374667849931194
^46 = gv: (name: "__cxa_end_catch") ; guid = 10158920175350430535
^47 = gv: (name: "_ZNK6Square4nameEv", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 4, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^11)))) ; guid = 10323071299762303951
^48 = gv: (name: "_ZTV5Shape", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^69, ^29, ^17, ^84, ^72)))) ; guid = 10401242542188437686
^49 = gv: (name: "dispatch", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 16, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 10684185348653899165
^50 = gv: (name: "_ZTVN10__cxxabiv120__si_class_type_infoE") ; guid = 10873349890511596996
^51 = gv: (name: "_ZTS6Circle", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1)))) ; guid = 10890506760047283635
^52 = gv: (name: "llvm.ctpop.i32") ; guid = 10956606204485869642
^53 = gv: (name: "computed.labels", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 1, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 11095223329597801990
^54 = gv: (name: "__cxa_throw") ; guid = 11744965366672030630
^55 = gv: (name: "asm_increment", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 2, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0)))) ; guid = 11900835244551531639
^56 = gv: (name: "global_array", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 11974311785566982680
^57 = gv: (name: "_ZTV6Square", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^64, ^35, ^71, ^63, ^47)))) ; guid = 12000453037716975893
^58 = gv: (name: "_Z8clamp_toIlET_S0_S0_S0_", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 24, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 12172488519211360901
^59 = gv: (name: "counter", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 12299425351804087176
^60 = gv: (name: "_ZN6CircleD2Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 5, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^29))))) ; guid = 12616642786089454055
^61 = gv: (name: "_ZN5ShapeC2Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 5, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^48)))) ; guid = 12695908245793106114
^62 = gv: (name: "message", summaries: (variable: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 0, constant: 1)))) ; guid = 12743218836795312721
^63 = gv: (name: "_ZN6SquareD0Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 6, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^71), (callee: ^9))))) ; guid = 13179826717808492193
^64 = gv: (name: "_ZTI6Square", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^50, ^34, ^69)))) ; guid = 13230415865853361137
^65 = gv: (name: "llvm.lifetime.end.p0") ; guid = 13244677477227836793
^66 = gv: (name: "ptr_into_array", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0), refs: (^56)))) ; guid = 13461359825252031286
^67 = gv: (name: "kinds_main", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 61, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 0, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 1, mustBeUnreachable: 0), calls: ((callee: ^21, tail: 1), (callee: ^7, tail: 1), (callee: ^78, tail: 1), (callee: ^49, tail: 1), (callee: ^83, tail: 1), (callee: ^77, tail: 1), (callee: ^22, tail: 1), (callee: ^85, tail: 1), (callee: ^30, tail: 1), (callee: ^68, tail: 1), (callee: ^19, tail: 1), (callee: ^27, tail: 1)), refs: (^56, ^45, ^88, ^62, readonly ^80, readonly ^66, readonly ^40)))) ; guid = 13522288381578583953
^68 = gv: (name: "negate", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 2, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 14370457003518464301
^69 = gv: (name: "_ZTI5Shape", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^75, ^70)))) ; guid = 14534566738853771329
^70 = gv: (name: "_ZTS5Shape", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1)))) ; guid = 14923871475266172186
^71 = gv: (name: "_ZN6SquareD2Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 9, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^29)), refs: (^57, ^82)))) ; guid = 15189965086572389629
^72 = gv: (name: "__cxa_pure_virtual") ; guid = 15445200097692986839
^73 = gv: (name: "__cxa_allocate_exception") ; guid = 15475840464582149017
^74 = gv: (name: "atomic_counter", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 15622024455342015354
^75 = gv: (name: "_ZTVN10__cxxabiv117__class_type_infoE") ; guid = 16105443863886496782
^76 = gv: (name: "_ZN6CircleC2Ed", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 11, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^61)), refs: (^10)))) ; guid = 16221646428499815309
^77 = gv: (name: "atomics", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 10, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^74)))) ; guid = 16258551743620071238
^78 = gv: (name: "sum_va", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 37, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 16310428060196446575
^79 = gv: (name: "_ZTI6Circle", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^50, ^69, ^51)))) ; guid = 16494207868068434385
^80 = gv: (name: "external_value") ; guid = 16518904081887295106
^81 = gv: (name: "_ZTI7Failure", summaries: (variable: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 0, writeonly: 0, constant: 1), refs: (^75, ^2)))) ; guid = 16633093234079303021
^82 = gv: (name: "_ZN6Square9destroyedE", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 17619084764922455031
^83 = gv: (name: "computed", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 1, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 9, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), refs: (^53)))) ; guid = 17772039566199173466
^84 = gv: (name: "_ZN5ShapeD0Ev", summaries: (function: (module: ^0, flags: (linkage: linkonce_odr, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 1, importType: definition, noRenameOnPromotion: 0), insts: 5, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 1)))) ; guid = 17772387598168273511
^85 = gv: (name: "minimum", summaries: (function: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 2, funcFlags: (readNone: 1, readOnly: 0, noRecurse: 1, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 1, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0)))) ; guid = 17828726782495523811
^86 = gv: (name: "_GLOBAL__sub_I_shapes.cpp", summaries: (function: (module: ^0, flags: (linkage: internal, visibility: default, notEligibleToImport: 1, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), insts: 2, funcFlags: (readNone: 0, readOnly: 0, noRecurse: 0, returnDoesNotAlias: 0, noInline: 1, alwaysInline: 0, noUnwind: 0, mayThrow: 0, hasUnknownCall: 0, mustBeUnreachable: 0), calls: ((callee: ^20))))) ; guid = 17893697459748335578
^87 = gv: (name: "__dso_handle") ; guid = 18232673344708187679
^88 = gv: (name: "tls_counter", summaries: (variable: (module: ^0, flags: (linkage: external, visibility: default, notEligibleToImport: 0, live: 0, dsoLocal: 1, canAutoHide: 0, importType: definition, noRenameOnPromotion: 0), varFlags: (readonly: 1, writeonly: 1, constant: 0)))) ; guid = 18361695433135236508
^89 = blockcount: 0
