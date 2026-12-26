//! A method's parameters and locals: of its IL, each in its slot; of its
//! native code, where the image says they are.

use std::collections::BTreeMap;

use turbonop_clr::r2r::variables::{self, Register};
use turbonop_clr::signature;
use turbonop_clr::tables::{MethodDefRow, ParamRow, StandAloneSigRow, TableId};

use super::ClrInfo;
use crate::clr_native::{FLOAT, STACK, definition};
use crate::{FunctionVariables, Place, VarRange, Variable};

impl ClrInfo<'_> {
    /// The parameters and locals of the method at `addr`: each in its slot,
    /// over the whole method (a local, over its scope, if the PDB says; its
    /// name, only the PDB does).
    pub(crate) fn variables(&self, addr: u64) -> Option<FunctionVariables> {
        let cli = self.image.as_ref()?;
        let md = cli.metadata();
        let all = self.methods();
        let Ok(i) = all.binary_search_by_key(&addr, |m| m.addr) else {
            return self.native_variables(addr);
        };
        let m = all[i];
        let row: MethodDefRow = md.row(m.rid)?;
        let sig = md
            .blob(row.signature)
            .and_then(signature::parse_method_sig)
            .ok()?;
        let end = m.code + m.code_size;
        let whole = (m.code, end);
        let variable = |name: String, ty: String, param, slot, (start, end)| Variable {
            name,
            type_index: 0,
            type_name: Some(ty),
            param,
            inlined: false,
            ranges: vec![VarRange {
                start,
                end,
                gaps: Vec::new(),
                place: Place::Slot { slot, param },
            }],
        };
        let mut variables = Vec::new();
        let mut first = 0;
        if sig.has_this() && !sig.explicit_this() {
            let owner = md
                .method_owner(m.rid)
                .and_then(|t| md.type_def_name(t).ok());
            let ty = owner.unwrap_or_default();
            variables.push(variable("this".into(), ty, true, 0, whole));
            first = 1;
        }
        let names: turbonop_hash::Map<u32, String> = md
            .method_params(m.rid)
            .filter_map(|p| md.row::<ParamRow>(p))
            .map(|p| (u32::from(p.sequence), md.string(p.name).into_owned()))
            .collect();
        for (n, ty) in (0u32..).zip(&sig.params) {
            let name = names.get(&(n + 1)).filter(|n| !n.is_empty()).cloned();
            let ty = md.type_sig_name(ty).unwrap_or_else(|_| "?".into());
            let slot = first + n;
            let name = name.unwrap_or_else(|| format!("A_{slot}"));
            variables.push(variable(name, ty, true, slot, whole));
        }
        let body = cli.method_body(m.rid).ok()??;
        let locals = (body.local_var_sig.table() == Some(TableId::StandAloneSig))
            .then(|| md.row::<StandAloneSigRow>(body.local_var_sig.rid()))
            .flatten()
            .and_then(|s| {
                let blob = md.blob(s.signature).ok()?;
                signature::parse_local_sig(blob).ok()
            })
            .unwrap_or_default();
        // (Compilers use a slot again for another scope's local.)
        let mut named = vec![false; locals.len()];
        let type_of = |slot: u32| {
            let ty = locals.get(slot as usize)?;
            Some(md.type_sig_name(ty).unwrap_or_else(|_| "?".into()))
        };
        for local in self.named_locals(m.rid) {
            let Some(ty) = type_of(local.slot) else {
                continue;
            };
            named[local.slot as usize] = true;
            let (start, size) = (u64::from(local.scope.0), u64::from(local.scope.1));
            let start = m.code.saturating_add(start).min(end);
            let stop = start.saturating_add(size).min(end);
            variables.push(variable(local.name, ty, false, local.slot, (start, stop)));
        }
        for (slot, named) in (0u32..).zip(named) {
            if !named && let Some(ty) = type_of(slot) {
                variables.push(variable(format!("V_{slot}"), ty, false, slot, whole));
            }
        }
        Some(FunctionVariables {
            start: m.addr,
            end: m.addr + m.size,
            variables,
            ..FunctionVariables::default()
        })
    }
    /// Where the variables of the native function at `addr` are, by their
    /// names and types in the IL that it is compiled from.
    fn native_variables(&self, addr: u64) -> Option<FunctionVariables> {
        let native = self.native()?;
        let index = native.function_at(addr)?;
        let range = native.range(index);
        let m = native.method_of(index)?;
        let found = variables::locations(native.image(), m.functions.start).ok()?;
        // (Its method's, if that is another assembly's, can't be named.)
        let own = definition(self.image.as_ref()?.metadata(), &m.method)
            .and_then(|token| self.method(token.rid()))
            .and_then(|il| self.variables(il.addr));
        let own = own.map(|own| own.variables).unwrap_or_default();
        let before = native.before(m, index);
        let half = if native.image().pe().optional_header().is_64() {
            8
        } else {
            4
        };
        let mut by: BTreeMap<(u32, u32), Variable> = BTreeMap::new();
        for l in found {
            // (Those of the method's other functions are theirs.)
            let place = |at: u32| {
                let at = u64::from(at).saturating_sub(before);
                range.start.saturating_add(at).min(range.end)
            };
            let (start, end) = (place(l.code.start), place(l.code.end));
            if start >= end {
                continue;
            }
            let variable = by
                .entry(order(l.variable))
                .or_insert_with(|| named(l.variable, &own));
            let ranges = places(l.place, half).into_iter().map(|place| VarRange {
                start,
                end,
                gaps: Vec::new(),
                place,
            });
            variable.ranges.extend(ranges);
        }
        let mut variables: Vec<Variable> = by.into_values().collect();
        for v in &mut variables {
            v.ranges.sort_by_key(|r| (r.start, r.end));
        }
        Some(FunctionVariables {
            start: range.start,
            end: range.end,
            variables,
            ..FunctionVariables::default()
        })
    }
}

/// What to have variables in the order of: the IL's, then the others.
fn order(variable: variables::Variable) -> (u32, u32) {
    use variables::Variable as V;
    match variable {
        V::Numbered(n) => (0, n),
        V::TypeContext => (1, 0),
        V::ReturnBuffer => (2, 0),
        V::VariableArguments => (3, 0),
        V::AsyncContinuation => (4, 0),
        V::Returned(at) => (5, at),
        V::Unknown => (6, 0),
    }
}

/// `variable`, without its places: as `own`, those of the IL, have it.
fn named(variable: variables::Variable, own: &[Variable]) -> Variable {
    use variables::Variable as V;
    let (name, param) = match variable {
        V::Numbered(number) => return numbered(number, own),
        V::TypeContext => ("[type arguments]".into(), true),
        V::ReturnBuffer => ("[return buffer]".into(), true),
        V::VariableArguments => ("[variable arguments]".into(), true),
        V::AsyncContinuation => ("[async continuation]".into(), true),
        V::Returned(at) => (format!("[returned by the call at IL_{at:04x}]"), false),
        V::Unknown => ("[not known]".into(), false),
    };
    unplaced(name, "?".into(), param)
}

/// The IL's variable `number`: an argument, or, after those, a local.
fn numbered(number: u32, own: &[Variable]) -> Variable {
    let arguments = own.iter().filter(|v| v.param).count();
    let arguments = u32::try_from(arguments).unwrap_or(u32::MAX);
    let its = match number.checked_sub(arguments) {
        Some(slot) => Place::Slot { slot, param: false },
        None => Place::Slot {
            slot: number,
            param: true,
        },
    };
    let mut names: Vec<&str> = Vec::new();
    let mut ty = None;
    // (One slot can be several locals', each in its scope.)
    for v in own
        .iter()
        .filter(|v| v.ranges.iter().any(|r| r.place == its))
    {
        ty = ty.or_else(|| v.type_name.clone());
        if !names.contains(&v.name.as_str()) {
            names.push(&v.name);
        }
    }
    let name = if names.is_empty() {
        format!("[IL variable {number}]")
    } else {
        names.join(" or ")
    };
    let ty = ty.unwrap_or_else(|| "?".into());
    unplaced(name, ty, matches!(its, Place::Slot { param: true, .. }))
}

fn unplaced(name: String, type_name: String, param: bool) -> Variable {
    Variable {
        name,
        type_index: 0,
        type_name: Some(type_name),
        param,
        inlined: false,
        ranges: Vec::new(),
    }
}

/// `place`, as every format's (`half`: the bytes in each of two registers).
/// Of one that is half in memory, the half in a register alone; of one that
/// there is no form for, nothing.
fn places(place: variables::Place, half: u32) -> Vec<Place> {
    use variables::Place as P;
    let number = |register: Register| match register {
        Register::General(n) => u16::try_from(n).ok(),
        Register::Float(n) => u16::try_from(n).ok()?.checked_add(FLOAT),
        Register::Stack => Some(STACK),
        // (As no name's.)
        Register::Unknown(n) => u16::try_from(n).ok()?.checked_add(2 * STACK),
    };
    let field = |register, field| {
        Some(Place::Field {
            register: number(register)?,
            field,
        })
    };
    let found = match place {
        P::Register(register) => [number(register).map(Place::Register), None],
        P::At(register) => [
            number(register).map(|register| Place::Relative {
                register,
                offset: 0,
            }),
            None,
        ],
        P::Memory { base, offset } => [
            number(base).map(|register| Place::Relative { register, offset }),
            None,
        ],
        P::AtMemory { base, offset } => [
            number(base).map(|register| Place::Pointed { register, offset }),
            None,
        ],
        P::Registers(first, second) => [field(first, 0), field(second, half)],
        P::RegisterThenMemory { register, .. } => [field(register, 0), None],
        P::MemoryThenRegister { register, .. } => [field(register, half), None],
        P::FloatStack(_) | P::VariableArgument(_) => [None, None],
    };
    found.into_iter().flatten().collect()
}
