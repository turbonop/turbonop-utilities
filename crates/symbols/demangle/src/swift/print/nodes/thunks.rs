// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Thunks and the other functions the compiler makes from functions.

use super::super::*;

impl Printer<'_> {
    /// A thunk, a partial application, or a part of an asynchronous function.
    pub(super) fn print_thunk(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::VTableThunk => {
                self.s("vtable thunk for ");
                self.pc(n, 1, depth);
                self.s(" dispatching to ");
                self.pc(n, 0, depth);
            }
            K::PartialApplyForwarder | K::PartialApplyObjCForwarder => {
                if self.options.shorten_partial_apply {
                    self.s("partial apply");
                } else if kind == K::PartialApplyForwarder {
                    self.s("partial apply forwarder");
                } else {
                    self.s("partial apply ObjC forwarder");
                }
                if self.has_children(n) {
                    self.s(" for ");
                    self.print_children(n, depth, None);
                }
            }
            K::ReabstractionThunk | K::ReabstractionThunkHelper => {
                if self.options.shorten_thunk {
                    self.s("thunk for ");
                    let l = self.last(n);
                    self.print(l, depth + 1, false);
                    return;
                }
                self.s("reabstraction thunk ");
                if kind == K::ReabstractionThunkHelper {
                    self.s("helper ");
                }
                let mut idx = 0;
                if self.nc(n) == 3 {
                    idx = 1;
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
                self.s("from ");
                self.pc(n, idx + 1, depth);
                self.s(" to ");
                self.pc(n, idx, depth);
            }
            K::ReabstractionThunkHelperWithGlobalActor => {
                self.pc(n, 0, depth);
                self.s(" with global actor constraint ");
                self.pc(n, 1, depth);
            }
            K::ReabstractionThunkHelperWithSelf => {
                self.s("reabstraction thunk ");
                let mut idx = 0;
                if self.nc(n) == 4 {
                    idx = 1;
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
                self.s("from ");
                self.pc(n, idx + 2, depth);
                self.s(" to ");
                self.pc(n, idx + 1, depth);
                self.s(" self ");
                self.pc(n, idx, depth);
            }
            K::CheckedObjCAsyncCompletionHandlerImpl | K::ObjCAsyncCompletionHandlerImpl => {
                if kind == K::CheckedObjCAsyncCompletionHandlerImpl {
                    self.s("checked ");
                }
                self.s("@objc completion handler block implementation for ");
                if self.nc(n) >= 4 {
                    self.pc(n, 3, depth);
                }
                self.pc(n, 0, depth);
                self.s(" with result type ");
                self.pc(n, 1, depth);
                let c = self.c(n, 2);
                match self.index(c) {
                    0 => {}
                    1 => self.s(" nonzero on error"),
                    2 => self.s(" zero on error"),
                    _ => self.s(" <invalid error flag>"),
                }
            }
            K::AsyncAwaitResumePartialFunction | K::AsyncSuspendResumePartialFunction => {
                if self.options.show_async_resume_partial {
                    self.s("(");
                    self.pc(n, 0, depth);
                    self.s(")");
                    self.s(if kind == K::AsyncAwaitResumePartialFunction {
                        " await resume partial function for "
                    } else {
                        " suspend resume partial function for "
                    });
                }
            }
            _ => self.valid = false,
        }
    }

    /// A key path's accessor, or its equality or hash operator.
    pub(super) fn print_key_path_helper(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::KeyPathGetterThunkHelper
            | K::KeyPathSetterThunkHelper
            | K::KeyPathUnappliedMethodThunkHelper
            | K::KeyPathAppliedMethodThunkHelper => {
                self.s(match kind {
                    K::KeyPathGetterThunkHelper => "key path getter for ",
                    K::KeyPathSetterThunkHelper => "key path setter for ",
                    K::KeyPathUnappliedMethodThunkHelper => "key path unapplied method ",
                    _ => "key path applied method ",
                });
                self.pc(n, 0, depth);
                self.s(" : ");
                for &child in self.children(n).get(1..).unwrap_or(&[]) {
                    if self.k(child) == K::IsSerialized {
                        self.s(", ");
                    }
                    self.print(child, depth + 1, false);
                }
            }
            K::KeyPathEqualsThunkHelper | K::KeyPathHashThunkHelper => {
                self.s("key path index ");
                self.s(if kind == K::KeyPathEqualsThunkHelper {
                    "equality"
                } else {
                    "hash"
                });
                self.s(" operator for ");
                let mut last_index = self.nc(n);
                let mut last = self.last(n);
                if self.k(last) == K::IsSerialized {
                    last_index -= 1;
                    last = match last_index.checked_sub(1) {
                        Some(i) => self.c(n, i),
                        None => {
                            self.valid = false;
                            return;
                        }
                    };
                }
                if self.k(last) == K::DependentGenericSignature {
                    self.print(last, depth + 1, false);
                    last_index -= 1;
                }
                self.s("(");
                for i in 0..last_index {
                    if i != 0 {
                        self.s(", ");
                    }
                    self.pc(n, i, depth);
                }
                self.s(")");
            }
            _ => self.valid = false,
        }
    }
}
