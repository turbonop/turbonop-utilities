//! A method's parameters and locals.

use turbonop_clr::signature;
use turbonop_clr::tables::{
    LocalScopeRow, LocalVariableRow, MethodDefRow, ParamRow, StandAloneSigRow, TableId,
};

use super::ClrInfo;
use crate::{FunctionVariables, Place, VarRange, Variable};

impl ClrInfo<'_> {
    /// The parameters and locals of the method at `addr`: each in its slot,
    /// over the whole method (a local, over its scope, if the PDB says; its
    /// name, only the PDB does).
    pub(crate) fn variables(&self, addr: u64) -> Option<FunctionVariables> {
        let cli = self.image.as_ref()?;
        let md = cli.metadata();
        let all = self.methods();
        let i = all.binary_search_by_key(&addr, |m| m.addr).ok()?;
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
        if let Some(pdb) = &self.pdb {
            for scope in pdb.local_scopes(m.rid) {
                let Some(s) = pdb.row::<LocalScopeRow>(scope) else {
                    continue;
                };
                let start = m.code.saturating_add(u64::from(s.start_offset)).min(end);
                let stop = start.saturating_add(u64::from(s.length)).min(end);
                for v in pdb.scope_variables(scope) {
                    let Some(v) = pdb.row::<LocalVariableRow>(v) else {
                        continue;
                    };
                    let slot = u32::from(v.index);
                    let Some(ty) = type_of(slot) else { continue };
                    named[slot as usize] = true;
                    let name = pdb.string(v.name).into_owned();
                    variables.push(variable(name, ty, false, slot, (start, stop)));
                }
            }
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
}
