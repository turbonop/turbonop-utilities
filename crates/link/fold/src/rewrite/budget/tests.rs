use super::*;

#[test]
fn sets() {
    assert!(subset(&[], &[1, 2]));
    assert!(subset(&[1, 3], &[0, 1, 2, 3]));
    assert!(!subset(&[1, 4], &[0, 1, 2, 3]));
    assert!(!subset(&[0, 1], &[1]));
    assert_eq!(intersection(&[0, 2, 4, 6], &[1, 2, 3, 4, 7]), vec![2, 4]);
    assert_eq!(intersection(&[0, 1], &[2, 3]), Vec::<u32>::new());
}

#[test]
fn limits() {
    let pct = |percent, floor, cap| MaxMembers::Percent {
        percent,
        floor,
        cap,
    };
    assert_eq!(MaxMembers::Count(50).limit(1000), 50);
    // Rounded up: 5% of 17 is 0.85, so 1; 25% of 88 is 22 exactly.
    assert_eq!(pct(5, 0, None).limit(17), 1);
    assert_eq!(pct(5, 0, None).limit(88), 5);
    assert_eq!(pct(25, 0, None).limit(88), 22);
    assert_eq!(pct(10, 0, None).limit(1), 1);
    assert_eq!(pct(200, 0, None).limit(3), 6);
    // 0% is nothing, unless a floor says otherwise.
    assert_eq!(pct(0, 0, None).limit(1000), 0);
    assert_eq!(pct(0, 16, None).limit(1000), 16);
    // The floor, for small libraries.
    assert_eq!(pct(25, 16, None).limit(17), 16);
    assert_eq!(pct(25, 16, None).limit(88), 22);
    assert_eq!(pct(5, 4, None).limit(17), 4);
    // The cap, for large ones; it wins over the floor.
    assert_eq!(pct(50, 16, Some(100)).limit(1000), 100);
    assert_eq!(pct(50, 16, Some(100)).limit(88), 44);
    assert_eq!(pct(50, 16, Some(8)).limit(10), 8);
    assert_eq!(pct(u64::MAX, 0, None).limit(usize::MAX), usize::MAX);
}

fn node(members: &[u32], weight: i64) -> Node {
    Node {
        key: Key {
            environment: 1,
            debug: 0,
            members: members.to_vec(),
        },
        weight,
    }
}

/// Candidates for `nodes`: each node's set and `extra`, with their
/// supersets.
fn candidates(nodes: &[Node], extra: &[&[u32]]) -> Vec<Candidate> {
    let mut keys: Vec<Vec<u32>> = nodes.iter().map(|n| n.key.members.clone()).collect();
    keys.extend(extra.iter().map(|e| e.to_vec()));
    keys.into_iter()
        .map(|members| Candidate {
            supersets: (0..nodes.len() as u32)
                .filter(|&n| subset(&members, &nodes[n as usize].key.members))
                .collect(),
            key: Key {
                environment: 1,
                debug: 0,
                members,
            },
            rigid: None,
        })
        .collect()
}

/// Three heavy sets that share three members: with a budget of one, their
/// intersection, which saves two copies of each group, beats any one of
/// them (three copies of a third of the groups); every node is given its
/// largest chosen subset.
#[test]
fn nested_sets_share_their_intersection() {
    let nodes = [
        node(&[0, 1, 2, 3], 10_000),
        node(&[0, 1, 2, 4], 10_000),
        node(&[0, 1, 2, 5], 10_000),
        node(&[6, 7], 100),
    ];
    let c = candidates(&nodes, &[&[0, 1, 2]]);
    let none = vec![false; c.len()];
    let rigid = HashMap::default();
    let chosen = greedy(&nodes, &c, &rigid, &none, 1, 0);
    assert_eq!(chosen, vec![4]);
    assert_eq!(
        assign(&nodes, &c, &chosen),
        vec![Some(4), Some(4), Some(4), None]
    );
    // With room for more, each node's own set adds one copy of its groups
    // (10,000 bytes, more than a member costs), and the intersection stays
    // chosen but holds nothing: every node has a larger subset now.
    let chosen = greedy(&nodes, &c, &rigid, &none, 10, 0);
    assert_eq!(chosen[0], 4);
    assert!(chosen.len() <= 10);
    let best = assign(&nodes, &c, &chosen);
    assert_eq!(&best[..3], &[Some(0), Some(1), Some(2)]);
    // The small pair saves less than a member costs: not chosen.
    assert_eq!(best[3], None);
    // A budget of zero chooses nothing.
    assert!(greedy(&nodes, &c, &rigid, &none, 0, 0).is_empty());
    // An excluded candidate isn't chosen.
    let mut ex = none.clone();
    ex[4] = true;
    assert!(!greedy(&nodes, &c, &rigid, &ex, 1, 0).contains(&4));
    // Nor one that saves less than the minimum asked, by the estimate.
    assert!(greedy(&nodes, &c, &rigid, &none, 10, 1 << 20).is_empty());
}

/// Only subsets: a candidate never fits a node whose set doesn't contain
/// it, so no group goes to a member that a member without its copy
/// anchors.
#[test]
fn a_node_gets_only_a_subset() {
    let nodes = [node(&[0, 1, 2], 50_000), node(&[1, 2, 3], 50_000)];
    let c = candidates(&nodes, &[&[1, 2], &[0, 3]]);
    let none = vec![false; c.len()];
    let chosen = greedy(&nodes, &c, &HashMap::default(), &none, 1, 0);
    assert_eq!(chosen, vec![2], "{{1, 2}} fits both");
    for (n, b) in assign(&nodes, &c, &chosen).iter().enumerate() {
        let b = b.unwrap();
        assert!(subset(&c[b as usize].key.members, &nodes[n].key.members));
    }
    // {0, 3} fits neither.
    assert!(c[3].supersets.is_empty());
}
