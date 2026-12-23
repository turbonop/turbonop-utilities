//! The graph's shape: how much each module is needed, and which load each
//! other round.

use std::collections::VecDeque;

use crate::{DepKind, Graph};

/// How much the image needs a module: the most any way to it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Need {
    /// It is the image.
    Root,
    /// It doesn't load without it.
    Required,
    /// It loads with it, but would do without (a weak library, an
    /// auxiliary filter's, a preloaded one).
    Optional,
    /// It loads when something first uses it (delay-loaded, lazy).
    Later,
}

impl Need {
    /// A word for it.
    pub fn name(self) -> &'static str {
        match self {
            Need::Root => "root",
            Need::Required => "required",
            Need::Optional => "optional",
            Need::Later => "later",
        }
    }
}

/// Whether a dependency of a kind is followed.
type Follows = fn(DepKind) -> bool;

impl Graph {
    /// How much the image needs each module.
    pub fn needs(&self) -> Vec<Need> {
        let mut out = vec![Need::Later; self.modules.len()];
        // (The least first: what is needed more overwrites it.)
        let ways: [(Need, Follows); 2] = [
            (Need::Optional, |k| !k.later()),
            (Need::Required, |k| !k.later() && !k.optional()),
        ];
        for (need, follows) in ways {
            let mut seen = vec![false; self.modules.len()];
            let mut queue = VecDeque::from([0]);
            while let Some(m) = queue.pop_front() {
                let Some(false) = seen.get(m) else { continue };
                seen[m] = true;
                out[m] = need;
                let deps = self.modules[m].deps.iter();
                queue.extend(deps.filter(|d| follows(d.kind)).map(|d| d.module));
            }
        }
        if let Some(root) = out.first_mut() {
            *root = Need::Root;
        }
        out
    }

    /// The modules that load each other round as they start (nothing
    /// delay-loaded), each group in the graph's order. (No error: a loader loads each once. But which of them is
    /// initialized first isn't by what each needs.)
    pub fn cycles(&self) -> Vec<Vec<usize>> {
        const NONE: usize = usize::MAX;
        let n = self.modules.len();
        // Tarjan's strongly connected components, without recursion: each
        // module on the way, and which of its dependencies is next.
        let mut index = vec![NONE; n];
        let mut low = vec![0; n];
        let mut on_stack = vec![false; n];
        let mut stack = Vec::new();
        let mut next = 0;
        let mut out = Vec::new();
        for start in 0..n {
            if index[start] != NONE {
                continue;
            }
            let mut way = vec![(start, 0)];
            while let Some((m, at)) = way.last_mut() {
                let m = *m;
                if *at == 0 {
                    index[m] = next;
                    low[m] = next;
                    next += 1;
                    stack.push(m);
                    on_stack[m] = true;
                }
                if let Some(d) = self.modules[m].deps.get(*at) {
                    *at += 1;
                    let t = d.module;
                    if t >= n || d.kind.later() {
                        continue;
                    }
                    if index[t] == NONE {
                        way.push((t, 0));
                    } else if on_stack[t] {
                        low[m] = low[m].min(index[t]);
                    }
                    continue;
                }
                way.pop();
                if let Some((parent, _)) = way.last() {
                    low[*parent] = low[*parent].min(low[m]);
                }
                if low[m] == index[m] {
                    let mut group = Vec::new();
                    while let Some(t) = stack.pop() {
                        on_stack[t] = false;
                        group.push(t);
                        if t == m {
                            break;
                        }
                    }
                    let mut deps = self.modules[m].deps.iter();
                    let itself = deps.any(|d| d.module == m && !d.kind.later());
                    if group.len() > 1 || itself {
                        group.sort_unstable();
                        out.push(group);
                    }
                }
            }
        }
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Dep, Module, Status};

    /// A graph of `edges`.
    fn graph(n: usize, edges: &[(usize, usize, DepKind)]) -> Graph {
        let mut g = Graph::default();
        for i in 0..n {
            g.modules.push(Module::new(i.to_string(), Status::Host, 0));
        }
        for &(from, module, kind) in edges {
            g.modules[from].deps.push(Dep {
                name: module.to_string(),
                kind,
                module,
                imports: Vec::new(),
            });
        }
        g
    }

    #[test]
    fn needed_by_the_strongest_way() {
        use DepKind::{DelayLoad, Import, WeakDylib};
        let g = graph(
            6,
            &[
                (0, 1, DelayLoad),
                (0, 2, WeakDylib),
                (2, 3, Import),
                (1, 4, Import),
                (0, 5, DelayLoad),
                (3, 5, Import),
                (5, 0, Import),
            ],
        );
        use Need::{Later, Optional, Root};
        assert_eq!(
            g.needs(),
            [Root, Later, Optional, Optional, Later, Optional]
        );
        let g = graph(3, &[(0, 1, WeakDylib), (0, 2, Import), (2, 1, Import)]);
        assert_eq!(g.needs(), [Root, Need::Required, Need::Required]);
    }

    #[test]
    fn cycles_are_grouped() {
        use DepKind::Import;
        let g = graph(
            6,
            &[
                (0, 1, Import),
                (1, 2, Import),
                (2, 3, Import),
                (3, 1, Import),
                (3, 4, Import),
                (4, 4, Import),
                (0, 5, Import),
                (5, 0, DepKind::DelayLoad),
            ],
        );
        assert_eq!(g.cycles(), [vec![1, 2, 3], vec![4]]);
        // Deep: no recursion.
        let n = 200_000;
        let edges: Vec<_> = (0..n).map(|i| (i, (i + 1) % n, Import)).collect();
        assert_eq!(graph(n, &edges).cycles()[0].len(), n);
        assert!(Graph::default().cycles().is_empty());
        assert!(Graph::default().needs().is_empty());
    }
}
